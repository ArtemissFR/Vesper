package main

// Images des tickets iTop : images intégrées aux journaux (InlineImage),
// photos de profil des personnes, envoi d'images depuis Vesper.

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"html"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type itImg struct {
	ID   string `json:"id,omitempty"`
	S    string `json:"s,omitempty"`
	Data string `json:"data,omitempty"` // image déjà en data: dans le HTML
}

var (
	reImgAttr   = regexp.MustCompile(`(?i)\b(src|data-img-id|data-img-secret)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`)
	reInlineURL = regexp.MustCompile(`(?i)operation=download_inlineimage&(?:amp;)?id=(\d+)&(?:amp;)?s=([A-Za-z0-9]+)`)
	reDataImg   = regexp.MustCompile(`^data:image/(png|jpeg|jpg|gif|webp|bmp);base64,[A-Za-z0-9+/=\s]+$`)
	reImgSecret = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)
)

// htmlImages relève les images d'un fragment HTML d'iTop.
func htmlImages(s string) []itImg {
	out := []itImg{}
	seen := map[string]bool{}
	for _, tag := range reImgTag.FindAllString(s, 40) {
		var im itImg
		for _, m := range reImgAttr.FindAllStringSubmatch(tag, -1) {
			v := strings.Trim(m[2], `"'`)
			switch strings.ToLower(m[1]) {
			case "data-img-id":
				if _, err := strconv.Atoi(v); err == nil {
					im.ID = v
				}
			case "data-img-secret":
				if reImgSecret.MatchString(v) {
					im.S = v
				}
			case "src":
				if u := reInlineURL.FindStringSubmatch(html.UnescapeString(v)); u != nil {
					if im.ID == "" {
						im.ID, im.S = u[1], u[2]
					}
				} else if len(v) < 4<<20 && reDataImg.MatchString(v) {
					im.Data = v
				}
			}
		}
		k := im.ID + "|" + im.Data
		if (im.ID != "" || im.Data != "") && !seen[k] {
			seen[k] = true
			out = append(out, im)
		}
	}
	return out
}

// itopImages renvoie le contenu des images intégrées demandées.
func itopImages(c connReq) (map[string]any, error) {
	ids := []string{}
	for _, id := range c.IDs {
		if id > 0 && len(ids) < 30 {
			ids = append(ids, strconv.Itoa(id))
		}
	}
	if len(ids) == 0 {
		return map[string]any{"items": map[string]string{}}, nil
	}
	r, err := itopPost(c, map[string]any{"operation": "core/get", "class": "InlineImage",
		"key": "SELECT InlineImage WHERE id IN (" + strings.Join(ids, ",") + ")", "output_fields": "contents"})
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	objs, _ := r["objects"].(map[string]any)
	for _, o := range objs {
		ob, _ := o.(map[string]any)
		f, _ := ob["fields"].(map[string]any)
		if u := blobURL(f["contents"], 8<<20); u != "" {
			out[idStr(ob["key"])] = u
		}
	}
	return map[string]any{"items": out}, nil
}

// blobURL transforme un champ AttributeBlob/Image d'iTop en URL data: (image uniquement).
func blobURL(v any, max int) string {
	ct, _ := v.(map[string]any)
	d, _ := ct["data"].(string)
	mt, _ := ct["mimetype"].(string)
	mt = strings.ToLower(mt)
	if d == "" || len(d) > max || !strings.HasPrefix(mt, "image/") || strings.Contains(mt, "svg") {
		return ""
	}
	return "data:" + mt + ";base64," + d
}

// itopPhotos renvoie la photo de profil des personnes demandées ("" sans photo).
// Avec Kind "users", renvoie pour chaque compte utilisateur la personne associée.
func itopPhotos(c connReq) (map[string]any, error) {
	if c.Kind == "users" {
		return itopUsers(c)
	}
	ids := []string{}
	for _, id := range c.IDs {
		if id > 0 && len(ids) < 60 {
			ids = append(ids, strconv.Itoa(id))
		}
	}
	out := map[string]string{}
	if len(ids) == 0 {
		return map[string]any{"items": out}, nil
	}
	for _, id := range ids {
		out[id] = ""
	}
	r, err := itopPost(c, map[string]any{"operation": "core/get", "class": "Person",
		"key": "SELECT Person WHERE id IN (" + strings.Join(ids, ",") + ")", "output_fields": "picture"})
	if err != nil {
		if strings.Contains(err.Error(), "picture") {
			// Version d'iTop sans photo de profil.
			return map[string]any{"items": out}, nil
		}
		return nil, err
	}
	objs, _ := r["objects"].(map[string]any)
	for _, o := range objs {
		ob, _ := o.(map[string]any)
		f, _ := ob["fields"].(map[string]any)
		out[idStr(ob["key"])] = blobURL(f["picture"], 3<<20)
	}
	return map[string]any{"items": out}, nil
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// farExpire : date d'expiration exigée par iTop pour les Attachment et
// InlineImage ; le nettoyage d'iTop ne touche que les objets non rattachés.
func farExpire() string {
	return time.Now().AddDate(20, 0, 0).Format("2006-01-02 15:04:05")
}

// itopInlineImage crée une image intégrée rattachée au ticket.
func itopInlineImage(c connReq, class, id string) (itImg, error) {
	f := c.File
	if f == nil || f.Data == "" {
		return itImg{}, errors.New("image manquante")
	}
	if len(f.Data) > 14<<20 {
		return itImg{}, errors.New("image trop lourde (10 Mo au plus)")
	}
	mt := strings.ToLower(f.Type)
	if !regexp.MustCompile(`^image/(png|jpeg|gif|webp|bmp)$`).MatchString(mt) {
		return itImg{}, errors.New("format d'image non pris en charge")
	}
	sec := randHex(10)
	fields := map[string]any{"item_class": class, "item_id": id, "secret": sec, "expire": farExpire(),
		"contents": map[string]any{"data": f.Data, "filename": cleanText(f.Name, 200), "mimetype": mt}}
	if c.Org > 0 {
		fields["item_org_id"] = c.Org
	}
	r, err := itopPost(c, map[string]any{"operation": "core/create", "comment": "Vesper", "class": "InlineImage", "fields": fields, "output_fields": "id"})
	if err != nil {
		return itImg{}, err
	}
	objs, _ := r["objects"].(map[string]any)
	for _, o := range objs {
		ob, _ := o.(map[string]any)
		if k := idStr(ob["key"]); k != "" {
			return itImg{ID: k, S: sec}, nil
		}
	}
	return itImg{}, errors.New("réponse inattendue d'iTop")
}

// imgsHTML produit les balises <img> des images intégrées, au format d'iTop.
func imgsHTML(base string, l []itImg) string {
	var b strings.Builder
	for _, im := range l {
		if _, err := strconv.Atoi(im.ID); err != nil || !reImgSecret.MatchString(im.S) {
			continue
		}
		u := base + "/pages/ajax.document.php?operation=download_inlineimage&id=" + im.ID + "&s=" + im.S
		b.WriteString(`<p><img src="` + html.EscapeString(u) + `" data-img-id="` + im.ID + `" data-img-secret="` + im.S + `" style="max-width:100%"></p>`)
	}
	return b.String()
}

// itopUsers associe les comptes utilisateurs (auteurs des journaux) à leur personne.
func itopUsers(c connReq) (map[string]any, error) {
	ids := []string{}
	for _, id := range c.IDs {
		if id > 0 && len(ids) < 60 {
			ids = append(ids, strconv.Itoa(id))
		}
	}
	out := map[string]string{}
	if len(ids) == 0 {
		return map[string]any{"items": out}, nil
	}
	r, err := itopPost(c, map[string]any{"operation": "core/get", "class": "User",
		"key": "SELECT User WHERE id IN (" + strings.Join(ids, ",") + ")", "output_fields": "contactid"})
	if err != nil {
		// Lire les comptes demande souvent un profil d'administrateur : sans ce droit, pas d'association.
		return map[string]any{"items": out, "denied": true}, nil
	}
	objs, _ := r["objects"].(map[string]any)
	for _, o := range objs {
		ob, _ := o.(map[string]any)
		f, _ := ob["fields"].(map[string]any)
		if p := idStr(f["contactid"]); p != "" {
			out[idStr(ob["key"])] = p
		}
	}
	return map[string]any{"items": out}, nil
}
