package app

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"html/template"
	"math/rand"
	"net/http"
	"os"
	"os/exec"
)

func user(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	rows, _ := db.Query("SELECT * FROM users WHERE id = " + id)
	_ = rows
	name := r.FormValue("name")
	fmt.Fprintf(w, "<p>%s</p>", name)
	exec.Command("sh", "-c", "ping "+r.FormValue("host")).Run()
	f, _ := os.Open("/data/" + r.FormValue("file"))
	_ = f
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)
	http.Get(r.FormValue("url"))
	_ = template.HTML(name)
	sessionToken := fmt.Sprint(rand.Int63())
	_ = sessionToken
	_ = &tls.Config{InsecureSkipVerify: true}
	_ = md5.Sum(nil)
}
