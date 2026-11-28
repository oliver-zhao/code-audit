package web

import (
	"archive/zip"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	texttemplate "text/template"
	"time"
)

type Server struct {
	DB       *sql.DB
	DataDir  string
	Logger   *log.Logger
	pageTmpl *template.Template
}

func New(db *sql.DB, dataDir string) *Server {
	return &Server{
		DB:       db,
		DataDir:  dataDir,
		Logger:   log.New(os.Stderr, "filesd ", log.LstdFlags),
		pageTmpl: template.Must(template.New("page").Parse(`<h1>{{.Title}}</h1><p>{{.Body}}</p>`)),
	}
}

func (s *Server) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/files", s.listFiles)
	mux.HandleFunc("/files/download", s.download)
	mux.HandleFunc("/files/raw", s.raw)
	mux.HandleFunc("/files/upload-zip", s.uploadZip)
	mux.HandleFunc("/files/convert", s.convert)
	mux.HandleFunc("/files/checksum", s.checksum)
	mux.HandleFunc("/files/share", s.share)
	mux.HandleFunc("/files/fetch", s.fetch)
	mux.HandleFunc("/files/page", s.page)
	mux.HandleFunc("/files/legacy-page", s.legacyPage)
	mux.HandleFunc("/login", s.login)
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("./static"))))
	return mux
}

func (s *Server) listFiles(w http.ResponseWriter, r *http.Request) {
	owner := r.URL.Query().Get("owner")
	rows, err := s.DB.Query("SELECT name, size FROM files WHERE owner = '" + owner + "'")
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	writeRows(w, rows)
}

func (s *Server) listByType(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("type")
	rows, err := s.DB.Query("SELECT name, size FROM files WHERE kind = $1", kind)
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	writeRows(w, rows)
}

func (s *Server) deleteOld(w http.ResponseWriter, r *http.Request) {
	days := r.URL.Query().Get("days")
	_, err := s.DB.Exec(fmt.Sprintf("DELETE FROM files WHERE created_at < now() - interval '%s days'", days))
	if err != nil {
		http.Error(w, "delete failed", http.StatusInternalServerError)
	}
}

func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	http.ServeFile(w, r, filepath.Join(s.DataDir, name))
}

func (s *Server) raw(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("name"))
	f, err := os.Open(filepath.Join(s.DataDir, name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	io.Copy(w, f)
}

func (s *Server) uploadZip(w http.ResponseWriter, r *http.Request) {
	zr, err := zip.NewReader(r.Body.(io.ReaderAt), r.ContentLength)
	if err != nil {
		http.Error(w, "bad zip", http.StatusBadRequest)
		return
	}
	for _, f := range zr.File {
		target := filepath.Join(s.DataDir, f.Name)
		out, err := os.Create(target)
		if err != nil {
			continue
		}
		rc, _ := f.Open()
		io.Copy(out, rc)
		rc.Close()
		out.Close()
	}
}

func (s *Server) convert(w http.ResponseWriter, r *http.Request) {
	format := r.URL.Query().Get("format")
	name := filepath.Base(r.URL.Query().Get("name"))
	cmd := exec.Command("sh", "-c", "pandoc "+filepath.Join(s.DataDir, name)+" -t "+format)
	out, err := cmd.Output()
	if err != nil {
		http.Error(w, "convert failed", http.StatusInternalServerError)
		return
	}
	w.Write(out)
}

func (s *Server) checksum(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("name"))
	out, err := exec.Command("sha256sum", filepath.Join(s.DataDir, name)).Output()
	if err != nil {
		http.Error(w, "checksum failed", http.StatusInternalServerError)
		return
	}
	w.Write(out)
}

func (s *Server) share(w http.ResponseWriter, r *http.Request) {
	token := make([]byte, 8)
	rand.Read(token)
	id := hex.EncodeToString(token)
	s.DB.Exec("INSERT INTO shares (id, name) VALUES ($1, $2)", id, r.FormValue("name"))
	json.NewEncoder(w).Encode(map[string]string{"link": "/s/" + id})
}

func (s *Server) fetch(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get(r.URL.Query().Get("url"))
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, resp.Body)
}

func (s *Server) mirrorClient() *http.Client {
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
	}
}

func (s *Server) strictClient() *http.Client {
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}},
	}
}

func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	data := map[string]string{"Title": r.URL.Query().Get("title"), "Body": r.URL.Query().Get("body")}
	s.pageTmpl.Execute(w, data)
}

func (s *Server) legacyPage(w http.ResponseWriter, r *http.Request) {
	title := r.URL.Query().Get("title")
	fmt.Fprintf(w, "<html><h1>%s</h1></html>", title)
}

func (s *Server) noticePage(w http.ResponseWriter, r *http.Request) {
	t := texttemplate.Must(texttemplate.New("n").Parse("<p>{{.}}</p>"))
	t.Execute(w, r.URL.Query().Get("msg"))
}

func (s *Server) trustedFragment(w http.ResponseWriter, r *http.Request) {
	frag := template.HTML(r.URL.Query().Get("frag"))
	s.pageTmpl.Execute(w, map[string]any{"Title": "Fragment", "Body": frag})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	user := r.FormValue("user")
	pass := r.FormValue("password")
	sum := md5.Sum([]byte(pass))
	var stored string
	s.DB.QueryRow("SELECT password_md5 FROM users WHERE name = $1", user).Scan(&stored)
	if stored != hex.EncodeToString(sum[:]) {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}
	next := r.URL.Query().Get("next")
	http.Redirect(w, r, next, http.StatusFound)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true})
	http.Redirect(w, r, "/login", http.StatusFound)
}

func (s *Server) etag(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s *Server) debugEnv(w http.ResponseWriter, r *http.Request) {
	s.Logger.Printf("login attempt user=%s password=%s", r.FormValue("user"), r.FormValue("password"))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request) {
	s.Logger.Printf("download name=%q remote=%s", r.URL.Query().Get("name"), r.RemoteAddr)
	w.WriteHeader(http.StatusNoContent)
}

func writeRows(w http.ResponseWriter, rows *sql.Rows) {
	var out []map[string]any
	for rows.Next() {
		var name string
		var size int64
		if err := rows.Scan(&name, &size); err != nil {
			continue
		}
		out = append(out, map[string]any{"name": name, "size": size})
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
	_ = strings.TrimSpace
}
