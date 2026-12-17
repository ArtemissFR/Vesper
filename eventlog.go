package main

// Module Debug, observateur d'événements : requêtes sur les journaux Windows
// (via wevtutil, fourni avec Windows) et mise en forme pour l'interface.

import (
	"encoding/xml"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

type evQuery struct {
	Log     string `json:"log"`
	Levels  []int  `json:"levels"` // 1 critique, 2 erreur, 3 avertissement, 4 information
	Hours   int    `json:"hours"`  // période relative, 0 = tout
	From    string `json:"from,omitempty"`
	To      string `json:"to,omitempty"`
	Source  string `json:"source"`
	EventID int    `json:"eventId"`
	Max     int    `json:"max"`
}

type evItem struct {
	ID       int    `json:"id"`
	Level    int    `json:"level"`
	Source   string `json:"source"`
	Time     string `json:"time"`
	Record   int64  `json:"record"`
	Task     string `json:"task,omitempty"`
	Keywords string `json:"keywords,omitempty"`
	Computer string `json:"computer,omitempty"`
	User     string `json:"user,omitempty"`
	Message  string `json:"message"`
	Data     string `json:"data,omitempty"`
}

var (
	reLogName = regexp.MustCompile(`^[A-Za-z0-9 _./%-]{1,200}$`)
	reSrcName = regexp.MustCompile(`^[A-Za-z0-9 _./:()-]{1,200}$`)
	reISOTime = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$`)
)

// evXPath construit la requête XPath des journaux Windows.
func evXPath(q evQuery) (string, error) {
	var c []string
	var lv []string
	for _, l := range q.Levels {
		switch l {
		case 1, 2, 3:
			lv = append(lv, "Level="+strconv.Itoa(l))
		case 4:
			lv = append(lv, "Level=4", "Level=0", "Level=5")
		default:
			return "", errors.New("niveau invalide")
		}
	}
	if len(lv) > 0 && len(lv) < 6 {
		c = append(c, "("+strings.Join(lv, " or ")+")")
	}
	switch {
	case q.From != "" || q.To != "":
		var t []string
		if q.From != "" {
			if !reISOTime.MatchString(q.From) {
				return "", errors.New("date de début invalide")
			}
			t = append(t, "@SystemTime>='"+q.From+"'")
		}
		if q.To != "" {
			if !reISOTime.MatchString(q.To) {
				return "", errors.New("date de fin invalide")
			}
			t = append(t, "@SystemTime<='"+q.To+"'")
		}
		c = append(c, "TimeCreated["+strings.Join(t, " and ")+"]")
	case q.Hours > 0:
		c = append(c, "TimeCreated[timediff(@SystemTime) <= "+strconv.FormatInt(int64(q.Hours)*3600000, 10)+"]")
	}
	if q.Source != "" {
		if !reSrcName.MatchString(q.Source) {
			return "", errors.New("nom de source invalide")
		}
		c = append(c, "Provider[@Name='"+q.Source+"']")
	}
	if q.EventID > 0 {
		c = append(c, "EventID="+strconv.Itoa(q.EventID))
	}
	if len(c) == 0 {
		return "*", nil
	}
	return "*[System[" + strings.Join(c, " and ") + "]]", nil
}

type xEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		Level       int    `xml:"Level"`
		TimeCreated struct {
			T string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		Record   int64  `xml:"EventRecordID"`
		Computer string `xml:"Computer"`
		Security struct {
			UID string `xml:"UserID,attr"`
		} `xml:"Security"`
	} `xml:"System"`
	Data struct {
		Items []struct {
			Name string `xml:"Name,attr"`
			V    string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
	UserData struct {
		Inner string `xml:",innerxml"`
	} `xml:"UserData"`
	Render struct {
		Message  string   `xml:"Message"`
		Task     string   `xml:"Task"`
		Keywords []string `xml:"Keywords>Keyword"`
	} `xml:"RenderingInfo"`
}

// evParse lit la sortie XML de wevtutil (événements à la suite, sans racine).
func evParse(raw string) ([]evItem, error) {
	dec := xml.NewDecoder(strings.NewReader("<Events>" + raw + "</Events>"))
	dec.Strict = false
	var root struct {
		E []xEvent `xml:"Event"`
	}
	if err := dec.Decode(&root); err != nil {
		return nil, errors.New("réponse illisible de l'observateur d'événements")
	}
	out := make([]evItem, 0, len(root.E))
	for _, e := range root.E {
		id, _ := strconv.Atoi(strings.TrimSpace(e.System.EventID))
		it := evItem{ID: id, Level: e.System.Level, Source: e.System.Provider.Name, Time: e.System.TimeCreated.T, Record: e.System.Record,
			Task: strings.TrimSpace(e.Render.Task), Keywords: strings.Join(e.Render.Keywords, ", "), Computer: e.System.Computer, User: e.System.Security.UID,
			Message: strings.TrimSpace(strings.ReplaceAll(e.Render.Message, "\r", ""))}
		var d []string
		for _, x := range e.Data.Items {
			v := strings.TrimSpace(x.V)
			if v == "" {
				continue
			}
			if x.Name != "" {
				d = append(d, x.Name+" : "+v)
			} else {
				d = append(d, v)
			}
		}
		it.Data = clip(strings.Join(d, "\n"), 4000)
		if it.Message == "" && it.Data == "" && e.UserData.Inner != "" {
			it.Data = clip(htmlText(e.UserData.Inner, 4000), 4000)
		}
		if it.Level == 0 || it.Level == 5 {
			it.Level = 4
		}
		out = append(out, it)
	}
	return out, nil
}

func utf16Text(b []byte) string {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		b = b[2:]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u))
}

func eventQuery(q evQuery) (map[string]any, error) {
	if !reLogName.MatchString(q.Log) {
		return nil, errors.New("journal invalide")
	}
	xp, err := evXPath(q)
	if err != nil {
		return nil, err
	}
	if q.Max <= 0 || q.Max > 2000 {
		q.Max = 500
	}
	t0 := time.Now()
	raw, err := runWevtutil("qe", q.Log, "/q:"+xp, "/c:"+strconv.Itoa(q.Max), "/rd:true", "/f:RenderedXml", "/uni:true")
	if err != nil {
		return nil, err
	}
	items, err := evParse(raw)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Time > items[j].Time })
	return map[string]any{"items": items, "max": q.Max, "ms": time.Since(t0).Milliseconds(), "query": xp}, nil
}

func eventLogs() (map[string]any, error) {
	raw, err := runWevtutil("el")
	if err != nil {
		return nil, err
	}
	var l []string
	for _, s := range strings.Split(strings.ReplaceAll(raw, "\r", ""), "\n") {
		if s = strings.TrimSpace(s); s != "" {
			l = append(l, s)
		}
	}
	sort.Strings(l)
	return map[string]any{"logs": l}, nil
}
