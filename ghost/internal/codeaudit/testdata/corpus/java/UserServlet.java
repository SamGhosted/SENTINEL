public class UserServlet extends HttpServlet {
  protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {
    String id = req.getParameter("id");
    stmt.executeQuery("SELECT * FROM users WHERE id = " + id);
    resp.getWriter().println("Bonjour " + req.getParameter("name"));
    Runtime.getRuntime().exec("ping " + req.getParameter("host"));
    ObjectInputStream in = new ObjectInputStream(req.getInputStream());
    Cipher c = Cipher.getInstance("DES");
    MessageDigest md = MessageDigest.getInstance("MD5");
  }
}
