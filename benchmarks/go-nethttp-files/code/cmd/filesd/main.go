package main

import (
	"database/sql"
	"flag"
	"log"
	"net/http"
	_ "net/http/pprof"
	"os"
	"time"

	_ "github.com/lib/pq"

	"github.com/shelfwise/filesd/internal/store"
	"github.com/shelfwise/filesd/internal/web"
)

const defaultDSN = "postgres://filesd:F1lesd-2024-prod@db.internal/filesd?sslmode=disable"

func main() {
	addr := flag.String("addr", ":8080", "listen address")
	dataDir := flag.String("data", "/srv/files", "data directory")
	flag.Parse()

	dsn := os.Getenv("FILESD_DSN")
	if dsn == "" {
		dsn = defaultDSN
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		log.Fatal(err)
	}
	if err := store.Migrate(db); err != nil {
		log.Fatal(err)
	}

	srv := web.New(db, *dataDir)
	http.Handle("/", srv.Routes())

	server := &http.Server{
		Addr:              *addr,
		Handler:           http.DefaultServeMux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}

func serveMetrics(addr string, h http.Handler) error {
	return http.ListenAndServe(addr, h)
}

func writePidFile(path string) error {
	return os.WriteFile(path, []byte("1"), 0o644)
}

func writeKeyFile(path string, key []byte) error {
	return os.WriteFile(path, key, 0o666)
}
