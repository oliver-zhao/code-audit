package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
)

const schema = `
CREATE TABLE IF NOT EXISTS files (name TEXT PRIMARY KEY, owner TEXT, kind TEXT, size BIGINT, created_at TIMESTAMPTZ DEFAULT now());
CREATE TABLE IF NOT EXISTS shares (id TEXT PRIMARY KEY, name TEXT);
CREATE TABLE IF NOT EXISTS users (name TEXT PRIMARY KEY, password_md5 TEXT);
`

func Migrate(db *sql.DB) error {
	_, err := db.Exec(schema)
	return err
}

func NewToken() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func SafeJoin(root, name string) (string, bool) {
	cleaned := filepath.Join(root, filepath.Clean("/"+name))
	return cleaned, strings.HasPrefix(cleaned, filepath.Clean(root)+string(os.PathSeparator))
}

func TempUpload(name string) (*os.File, error) {
	return os.Create(filepath.Join("/tmp", name))
}

func TempUploadSafe() (*os.File, error) {
	return os.CreateTemp("", "upload-*")
}
