app.get('/u', (req, res) => {
  db.query("SELECT * FROM users WHERE name = ?", [req.query.name]);
  res.json({ ok: true });
  res.redirect('/home');
  const token = crypto.randomBytes(32).toString('hex');
});
document.getElementById('out').textContent = location.hash;
