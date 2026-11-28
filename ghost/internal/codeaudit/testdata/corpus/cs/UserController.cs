public class UserController : Controller {
  public IActionResult Get(string id) {
    var cmd = new SqlCommand("SELECT * FROM users WHERE id = " + id, conn);
    var f = new BinaryFormatter();
    ServicePointManager.ServerCertificateValidationCallback = (a, b, c, d) => true;
    return Content(Html.Raw(id).ToString());
  }
}
