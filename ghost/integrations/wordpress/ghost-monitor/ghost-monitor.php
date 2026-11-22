<?php
/**
 * Plugin Name:       GHOST Monitor
 * Description:       Writes the security events of this site (administration logins, failed logins, new administrators, plugin and theme changes) to a local file read by GHOST Blue Team. Sends nothing over the network, stores no password.
 * Version:           1.0.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * License:           MIT
 *
 * GHOST reads the file with its file follower, neutral endpoint format:
 *   GHOST_BLUE_FILES=source=boutique-wp,format=edr,path=/var/log/ghost/wordpress.jsonl
 * The path is set with the GHOST_MONITOR_LOG constant in wp-config.php
 * (default: wp-content/ghost-monitor/events.jsonl, protected by .htaccess).
 */

if (!defined('ABSPATH')) {
	exit;
}

final class Ghost_Monitor {
	const MAX_FIELD = 200;

	/** File the events are appended to (one JSON object per line). */
	private static function path() {
		if (defined('GHOST_MONITOR_LOG') && is_string(GHOST_MONITOR_LOG) && GHOST_MONITOR_LOG !== '') {
			return GHOST_MONITOR_LOG;
		}
		$dir = WP_CONTENT_DIR . '/ghost-monitor';
		if (!is_dir($dir)) {
			wp_mkdir_p($dir);
			// The file must never be served to visitors.
			@file_put_contents($dir . '/.htaccess', "Require all denied\nDeny from all\n");
			@file_put_contents($dir . '/index.php', "<?php // Silence.\n");
		}
		return $dir . '/events.jsonl';
	}

	private static function clean($s) {
		$s = preg_replace('/[\x00-\x1F\x7F]/u', ' ', (string) $s);
		return function_exists('mb_substr') ? mb_substr($s, 0, self::MAX_FIELD) : substr($s, 0, self::MAX_FIELD);
	}

	/** Visitor address as seen by PHP (behind a proxy, configure the web server's real-IP module). */
	private static function source_ip() {
		$ip = isset($_SERVER['REMOTE_ADDR']) ? (string) $_SERVER['REMOTE_ADDR'] : '';
		return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '';
	}

	private static function host() {
		$h = wp_parse_url(home_url(), PHP_URL_HOST);
		return is_string($h) ? strtolower($h) : 'wordpress';
	}

	/** Appends one event in GHOST's neutral endpoint format (docs/ghost/BLUE-CONNECTEURS.md). */
	public static function emit($category, $action, $outcome, $user = '', $message = '', $detection = '') {
		$event = array(
			'id'        => 'wp-' . bin2hex(random_bytes(8)),
			'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
			'hostname'  => self::host(),
			'category'  => $category,
			'action'    => $action,
			'outcome'   => $outcome,
			'user'      => self::clean($user),
			'process'   => 'wordpress',
			'src_ip'    => self::source_ip(),
			'message'   => self::clean($message),
		);
		if ($detection !== '') {
			$event['detection'] = self::clean($detection);
			$event['severity']  = 'medium';
		}
		$line = wp_json_encode($event, JSON_UNESCAPED_SLASHES) . "\n";
		// One write with an exclusive lock: lines never interleave.
		@file_put_contents(self::path(), $line, FILE_APPEND | LOCK_EX);
	}

	public static function init() {
		add_action('wp_login', function ($login, $user) {
			$admin = user_can($user, 'manage_options');
			self::emit('auth', $admin ? 'admin.login' : 'login', 'success', $login, $admin ? 'administrator login' : 'login');
		}, 10, 2);
		add_action('wp_login_failed', function ($login) {
			self::emit('auth', 'login', 'failure', $login, 'failed login');
		});
		add_action('set_user_role', function ($user_id, $role, $old_roles) {
			$u = get_userdata($user_id);
			if ($role === 'administrator') {
				self::emit('config', 'account.privileged-group-add', 'success', $u ? $u->user_login : (string) $user_id,
					'role set to administrator (was: ' . implode(',', (array) $old_roles) . ')', 'wordpress-new-administrator');
			}
		}, 10, 3);
		add_action('user_register', function ($user_id) {
			$u = get_userdata($user_id);
			if ($u && in_array('administrator', (array) $u->roles, true)) {
				self::emit('config', 'account.create', 'success', $u->user_login, 'administrator account created', 'wordpress-new-administrator');
			}
		});
		add_action('activated_plugin', function ($plugin) {
			$me = wp_get_current_user();
			self::emit('config', 'plugin.activate', 'success', $me ? $me->user_login : '', 'plugin activated: ' . $plugin);
		});
		add_action('deactivated_plugin', function ($plugin) {
			$me = wp_get_current_user();
			self::emit('config', 'plugin.deactivate', 'success', $me ? $me->user_login : '', 'plugin deactivated: ' . $plugin);
		});
		add_action('upgrader_process_complete', function ($upgrader, $extra) {
			$me = wp_get_current_user();
			$what = isset($extra['type']) ? $extra['type'] : 'component';
			$act  = isset($extra['action']) ? $extra['action'] : 'update';
			self::emit('config', $what . '.' . $act, 'success', $me ? $me->user_login : '', $what . ' ' . $act);
		}, 10, 2);
		add_action('switch_theme', function ($name) {
			$me = wp_get_current_user();
			self::emit('config', 'theme.switch', 'success', $me ? $me->user_login : '', 'theme switched to ' . $name);
		});
	}
}

Ghost_Monitor::init();
