const { exec } = require('child_process');
app.get('/u', (req, res) => {
  db.query("SELECT * FROM users WHERE name = '" + req.query.name + "'");
  exec(`ls ${req.query.dir}`);
  res.send('<h1>' + req.query.q + '</h1>');
  res.redirect(req.query.next);
  fs.readFile(path.join(__dirname, req.params.file));
  const token = Math.random().toString(36);
  const payload = jwt.decode(req.headers.authorization);
  fetch(req.query.url);
});
document.getElementById('out').innerHTML = location.hash;
