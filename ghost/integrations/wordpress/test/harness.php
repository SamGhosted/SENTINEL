<?php
// Runs the plugin with minimal stand-ins for the WordPress functions it
// uses, fires its hooks, and prints the event file (php wordpress/test/harness.php OUT).
define('ABSPATH', __DIR__);
$out = $argv[1];
define('GHOST_MONITOR_LOG', $out);
define('WP_CONTENT_DIR', sys_get_temp_dir());
$GLOBALS['hooks'] = [];
function add_action($h, $cb, $p = 10, $n = 1) { $GLOBALS['hooks'][$h][] = $cb; }
function do_action($h, ...$a) { foreach ($GLOBALS['hooks'][$h] ?? [] as $cb) { $cb(...$a); } }
function wp_json_encode($v, $f = 0) { return json_encode($v, $f); }
function home_url() { return 'https://Boutique.Example/'; }
function wp_parse_url($u, $c) { return parse_url($u, $c); }
function wp_mkdir_p($d) { return mkdir($d, 0755, true); }
function user_can($u, $cap) { return $u->login === 'admin'; }
function get_userdata($id) { return (object) ['user_login' => 'eve', 'roles' => ['administrator']]; }
function wp_get_current_user() { return (object) ['user_login' => 'admin']; }
$_SERVER['REMOTE_ADDR'] = '203.0.113.9';
require __DIR__ . '/../ghost-monitor/ghost-monitor.php';
do_action('wp_login_failed', "admin\nBcc: x");
do_action('wp_login', 'admin', (object) ['login' => 'admin']);
do_action('set_user_role', 7, 'administrator', ['subscriber']);
do_action('activated_plugin', 'evil/evil.php');
