package app

import (
	"database/sql"
	"net/http"
	"os/exec"
)

func safe(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rows, _ := db.Query("SELECT * FROM users WHERE id = $1", id)
	_ = rows
	exec.Command("ping", "-c", "1", "localhost").Run()
	http.Redirect(w, r, "/home", http.StatusFound)
}
