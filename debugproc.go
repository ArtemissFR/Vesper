package main

// Module Debug, gestionnaire de tâches : enregistrement de l'usage des processus
// (processeur, mémoire, disque) entre « Enregistrer » et « Arrêter », pour
// retrouver ce qui a causé une lenteur, et sous quel compte.

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"sync"
	"time"
)

type procSnap struct {
	PID   uint32
	Name  string
	User  string
	Path  string
	CPU   float64 // secondes de processeur consommées depuis le lancement
	WS    uint64  // mémoire de travail (octets)
	IO    uint64  // octets lus et écrits depuis le lancement
	Start int64   // date de lancement (identifie le processus avec le PID)
}

type sysSnap struct {
	Busy, Total float64 // temps processeur cumulés (secondes)
	MemUsed     uint64
	MemTotal    uint64
}

type procAgg struct {
	Key     string  `json:"key"`
	PID     uint32  `json:"pid"`
	Name    string  `json:"name"`
	User    string  `json:"user"`
	Path    string  `json:"path,omitempty"`
	CPUSec  float64 `json:"cpuSec"`
	PeakCPU float64 `json:"peakCpu"`
	PeakWS  uint64  `json:"peakMem"`
	sumWS   float64
	n       int
	AvgWS   uint64 `json:"avgMem"`
	IO      uint64 `json:"io"`
	First   int64  `json:"first"`
	Last    int64  `json:"last"`
	lastCPU float64
	lastIO  uint64
}

type topItem struct {
	Name string  `json:"n"`
	User string  `json:"u"`
	CPU  float64 `json:"c"`
	Mem  uint64  `json:"m"`
}

type tPoint struct {
	T   int64     `json:"t"`
	CPU float64   `json:"cpu"`
	Mem float64   `json:"mem"`
	IO  float64   `json:"io"` // octets par seconde, tous processus
	Top []topItem `json:"top"`
}

type slowSpan struct {
	From    int64     `json:"from"`
	To      int64     `json:"to"`
	PeakCPU float64   `json:"peakCpu"`
	PeakMem float64   `json:"peakMem"`
	Why     string    `json:"why"`
	Culprit []topItem `json:"culprits"`
}

type userAgg struct {
	User    string  `json:"user"`
	CPUSec  float64 `json:"cpuSec"`
	PeakMem uint64  `json:"peakMem"`
	IO      uint64  `json:"io"`
	Procs   int     `json:"procs"`
}

type procReport struct {
	Start    int64      `json:"start"`
	End      int64      `json:"end"`
	Interval float64    `json:"interval"`
	NCPU     int        `json:"ncpu"`
	MemTotal uint64     `json:"memTotal"`
	Samples  int        `json:"samples"`
	AvgCPU   float64    `json:"avgCpu"`
	PeakCPU  float64    `json:"peakCpu"`
	AvgMem   float64    `json:"avgMem"`
	PeakMem  float64    `json:"peakMem"`
	Timeline []tPoint   `json:"timeline"`
	Procs    []procAgg  `json:"procs"`
	Users    []userAgg  `json:"users"`
	Slow     []slowSpan `json:"slow"`
	Partial  bool       `json:"partial"` // des processus n'ont pas pu être lus (droits)
}

type recorder struct {
	sync.Mutex
	on       bool
	stop     chan struct{}
	start    time.Time
	interval time.Duration
	maxDur   time.Duration
	prevSys  sysSnap
	prevT    time.Time
	prev     map[string]procSnap
	aggs     map[string]*procAgg
	tl       []tPoint
	partial  bool
	memTotal uint64
	last     *procReport
	err      string
}

var procRec = &recorder{}

var (
	snapProcs  func() ([]procSnap, bool, error) // bool : lecture partielle
	snapSystem func() (sysSnap, error)
)

func pkey(p procSnap) string {
	return strconv.FormatUint(uint64(p.PID), 10) + "-" + strconv.FormatInt(p.Start, 10)
}

func (r *recorder) begin(interval, maxDur time.Duration) error {
	r.Lock()
	defer r.Unlock()
	if r.on {
		return errors.New("un enregistrement est déjà en cours")
	}
	if snapProcs == nil {
		return errors.New("le gestionnaire de tâches n'est disponible que sous Windows")
	}
	ps, part, err := snapProcs()
	if err != nil {
		return err
	}
	sy, err := snapSystem()
	if err != nil {
		return err
	}
	r.on, r.stop, r.start, r.interval, r.maxDur = true, make(chan struct{}), time.Now(), interval, maxDur
	r.prevSys, r.prevT, r.prev, r.aggs, r.tl, r.partial, r.memTotal, r.err = sy, time.Now(), map[string]procSnap{}, map[string]*procAgg{}, nil, part, sy.MemTotal, ""
	for _, p := range ps {
		r.prev[pkey(p)] = p
	}
	go r.loop(r.stop)
	return nil
}

func (r *recorder) loop(stop chan struct{}) {
	t := time.NewTicker(r.interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			r.sample()
			r.Lock()
			over := r.on && time.Since(r.start) >= r.maxDur
			r.Unlock()
			if over {
				r.end()
				return
			}
		}
	}
}

func (r *recorder) sample() {
	ps, part, err := snapProcs()
	if err != nil {
		r.Lock()
		r.err = err.Error()
		r.Unlock()
		return
	}
	sy, _ := snapSystem()
	now := time.Now()
	r.Lock()
	defer r.Unlock()
	if !r.on {
		return
	}
	r.partial = r.partial || part
	dt := now.Sub(r.prevT).Seconds()
	if dt <= 0 {
		return
	}
	ncpu := float64(runtime.NumCPU())
	pt := tPoint{T: now.UnixMilli()}
	if d := sy.Total - r.prevSys.Total; d > 0 {
		pt.CPU = math.Max(0, math.Min(100, (sy.Busy-r.prevSys.Busy)/d*100))
	}
	if sy.MemTotal > 0 {
		pt.Mem = float64(sy.MemUsed) / float64(sy.MemTotal) * 100
	}
	cur := map[string]procSnap{}
	var tops []topItem
	var ioTot uint64
	for _, p := range ps {
		k := pkey(p)
		cur[k] = p
		old, seen := r.prev[k]
		dCPU, dIO := 0.0, uint64(0)
		if seen {
			dCPU = math.Max(0, p.CPU-old.CPU)
			if p.IO >= old.IO {
				dIO = p.IO - old.IO
			}
		}
		pct := math.Min(100, dCPU/(dt*ncpu)*100)
		a := r.aggs[k]
		if a == nil {
			a = &procAgg{Key: k, PID: p.PID, Name: p.Name, User: p.User, Path: p.Path, First: pt.T}
			r.aggs[k] = a
		}
		a.CPUSec += dCPU
		a.IO += dIO
		ioTot += dIO
		a.PeakCPU = math.Max(a.PeakCPU, pct)
		if p.WS > a.PeakWS {
			a.PeakWS = p.WS
		}
		a.sumWS += float64(p.WS)
		a.n++
		a.Last = pt.T
		if a.User == "" && p.User != "" {
			a.User = p.User
		}
		tops = append(tops, topItem{Name: p.Name, User: p.User, CPU: round1(pct), Mem: p.WS})
	}
	sort.Slice(tops, func(i, j int) bool {
		return tops[i].CPU > tops[j].CPU || tops[i].CPU == tops[j].CPU && tops[i].Mem > tops[j].Mem
	})
	if len(tops) > 5 {
		tops = tops[:5]
	}
	pt.Top, pt.IO, pt.CPU, pt.Mem = tops, float64(ioTot)/dt, round1(pt.CPU), round1(pt.Mem)
	r.tl = append(r.tl, pt)
	if len(r.tl) > 50000 {
		r.tl = r.tl[1:]
	}
	r.prev, r.prevSys, r.prevT = cur, sy, now
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

// end arrête l'enregistrement et construit le rapport.
func (r *recorder) end() *procReport {
	r.Lock()
	defer r.Unlock()
	if !r.on {
		return r.last
	}
	close(r.stop)
	r.on = false
	rep := buildReport(r.start, time.Now(), r.interval, r.tl, r.aggs, r.memTotal, r.partial)
	r.last = rep
	return rep
}

func buildReport(start, end time.Time, interval time.Duration, tl []tPoint, aggs map[string]*procAgg, memTotal uint64, partial bool) *procReport {
	rep := &procReport{Start: start.UnixMilli(), End: end.UnixMilli(), Interval: interval.Seconds(), NCPU: runtime.NumCPU(), MemTotal: memTotal, Samples: len(tl), Partial: partial}
	rep.Slow, rep.Users, rep.Procs, rep.Timeline = []slowSpan{}, []userAgg{}, []procAgg{}, []tPoint{}
	for _, p := range tl {
		rep.AvgCPU += p.CPU
		rep.AvgMem += p.Mem
		rep.PeakCPU = math.Max(rep.PeakCPU, p.CPU)
		rep.PeakMem = math.Max(rep.PeakMem, p.Mem)
	}
	if n := float64(len(tl)); n > 0 {
		rep.AvgCPU, rep.AvgMem = round1(rep.AvgCPU/n), round1(rep.AvgMem/n)
	}
	// Moments de lenteur : processeur ≥ 85 % ou mémoire ≥ 90 %, périodes proches fusionnées.
	var cur *slowSpan
	culprits := map[string]*topItem{}
	flush := func() {
		if cur == nil {
			return
		}
		var l []topItem
		for _, c := range culprits {
			l = append(l, *c)
		}
		sort.Slice(l, func(i, j int) bool { return l[i].CPU > l[j].CPU })
		if len(l) > 3 {
			l = l[:3]
		}
		for i := range l {
			l[i].CPU = round1(l[i].CPU)
		}
		if l == nil {
			l = []topItem{}
		}
		cur.Culprit = l
		rep.Slow = append(rep.Slow, *cur)
		cur, culprits = nil, map[string]*topItem{}
	}
	gap := int64(3 * interval / time.Millisecond)
	for _, p := range tl {
		hot := p.CPU >= 85 || p.Mem >= 90
		if !hot {
			if cur != nil && p.T-cur.To > gap {
				flush()
			}
			continue
		}
		if cur == nil {
			cur = &slowSpan{From: p.T, To: p.T}
		}
		cur.To = p.T
		cur.PeakCPU = math.Max(cur.PeakCPU, p.CPU)
		cur.PeakMem = math.Max(cur.PeakMem, p.Mem)
		switch {
		case cur.PeakCPU >= 85 && cur.PeakMem >= 90:
			cur.Why = "processeur et mémoire"
		case cur.PeakCPU >= 85:
			cur.Why = "processeur"
		default:
			cur.Why = "mémoire"
		}
		for _, t := range p.Top {
			k := t.Name + "|" + t.User
			c := culprits[k]
			if c == nil {
				c = &topItem{Name: t.Name, User: t.User}
				culprits[k] = c
			}
			c.CPU = math.Max(c.CPU, t.CPU)
			if t.Mem > c.Mem {
				c.Mem = t.Mem
			}
		}
	}
	flush()
	// Courbe réduite à 720 points au plus, en gardant les pics.
	if len(tl) > 720 {
		step := float64(len(tl)) / 720
		var out []tPoint
		for i := 0; i < 720; i++ {
			a, b := int(float64(i)*step), int(float64(i+1)*step)
			if b > len(tl) {
				b = len(tl)
			}
			best := tl[a]
			for _, p := range tl[a:b] {
				if p.CPU > best.CPU {
					best = p
				}
			}
			out = append(out, best)
		}
		tl = out
	}
	if tl != nil {
		rep.Timeline = tl
	}
	users := map[string]*userAgg{}
	var all []procAgg
	for _, a := range aggs {
		if a.n > 0 {
			a.AvgWS = uint64(a.sumWS / float64(a.n))
		}
		a.CPUSec = math.Round(a.CPUSec*100) / 100
		a.PeakCPU = round1(a.PeakCPU)
		all = append(all, *a)
		u := a.User
		if u == "" {
			u = "Inconnu"
		}
		ua := users[u]
		if ua == nil {
			ua = &userAgg{User: u}
			users[u] = ua
		}
		ua.CPUSec += a.CPUSec
		ua.IO += a.IO
		ua.Procs++
	}
	// Mémoire de pointe par compte : somme des processus du compte au même instant (approchée par leurs pics).
	for _, a := range all {
		u := a.User
		if u == "" {
			u = "Inconnu"
		}
		users[u].PeakMem += a.AvgWS
	}
	sort.Slice(all, func(i, j int) bool {
		return all[i].CPUSec > all[j].CPUSec || all[i].CPUSec == all[j].CPUSec && all[i].PeakWS > all[j].PeakWS
	})
	if len(all) > 200 {
		all = all[:200]
	}
	if all != nil {
		rep.Procs = all
	}
	for _, u := range users {
		u.CPUSec = math.Round(u.CPUSec*100) / 100
		rep.Users = append(rep.Users, *u)
	}
	sort.Slice(rep.Users, func(i, j int) bool { return rep.Users[i].CPUSec > rep.Users[j].CPUSec })
	return rep
}

func (r *recorder) status() map[string]any {
	r.Lock()
	defer r.Unlock()
	st := map[string]any{"on": r.on, "available": snapProcs != nil, "err": r.err}
	if r.on {
		st["start"] = r.start.UnixMilli()
		st["interval"] = r.interval.Seconds()
		st["maxDur"] = r.maxDur.Seconds()
		n := len(r.tl)
		from := n - 90
		if from < 0 {
			from = 0
		}
		st["recent"] = r.tl[from:]
		st["samples"] = n
	}
	return st
}

func registerDebug(mux *http.ServeMux, inSession func(*http.Request) bool) {
	mux.HandleFunc("/api/debug/proc", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) || r.Method != http.MethodPost {
			http.Error(w, "refusé", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Query().Get("op") {
		case "start":
			var c struct{ Interval, Max float64 }
			b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<10))
			json.Unmarshal(b, &c)
			iv := time.Duration(math.Max(1, math.Min(10, c.Interval)) * float64(time.Second))
			mx := time.Duration(math.Max(60, math.Min(8*3600, c.Max)) * float64(time.Second))
			if err := procRec.begin(iv, mx); err != nil {
				logErr("Debug", "enregistrement des processus", "", err)
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			json.NewEncoder(w).Encode(procRec.status())
		case "stop":
			rep := procRec.end()
			if rep == nil {
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]string{"error": "aucun enregistrement en cours"})
				return
			}
			json.NewEncoder(w).Encode(rep)
		case "last":
			procRec.Lock()
			rep := procRec.last
			procRec.Unlock()
			json.NewEncoder(w).Encode(map[string]any{"report": rep})
		default:
			json.NewEncoder(w).Encode(procRec.status())
		}
	})
	mux.HandleFunc("/api/debug/events", func(w http.ResponseWriter, r *http.Request) {
		if !inSession(r) || r.Method != http.MethodPost {
			http.Error(w, "refusé", 401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		var q evQuery
		b, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 8<<10))
		if json.Unmarshal(b, &q) != nil {
			http.Error(w, "requête invalide", 400)
			return
		}
		var res any
		var err error
		if r.URL.Query().Get("op") == "logs" {
			res, err = eventLogs()
		} else {
			res, err = eventQuery(q)
		}
		if err != nil {
			logErr("Debug", "observateur d'événements", q.Log, err)
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(res)
	})
}
