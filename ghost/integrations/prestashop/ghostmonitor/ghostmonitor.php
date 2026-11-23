<?php
/**
 * GHOST Monitor for PrestaShop: writes the back-office security events
 * (employee logins, new employees, module installs) to a local file read by
 * GHOST Blue Team (format "edr"). Sends nothing over the network.
 *
 * NOT TESTED on a running PrestaShop (audit of 2026-11-22): the hooks used
 * exist in PrestaShop 1.7.7 and 8.x; validate on a test shop first.
 */

if (!defined('_PS_VERSION_')) {
    exit;
}

class GhostMonitor extends Module
{
    public function __construct()
    {
        $this->name = 'ghostmonitor';
        $this->tab = 'administration';
        $this->version = '1.0.0';
        $this->author = 'GHOST';
        $this->need_instance = 0;
        $this->ps_versions_compliancy = ['min' => '1.7.7', 'max' => _PS_VERSION_];
        parent::__construct();
        $this->displayName = 'GHOST Monitor';
        $this->description = 'Back-office security events for GHOST Blue Team (local file, nothing sent).';
    }

    public function install()
    {
        return parent::install()
            && $this->registerHook('actionAdminLoginControllerLoginAfter')
            && $this->registerHook('actionObjectEmployeeAddAfter')
            && $this->registerHook('actionModuleInstallAfter');
    }

    private function path()
    {
        $p = Configuration::get('GHOST_MONITOR_LOG');
        if (is_string($p) && $p !== '') {
            return $p;
        }
        $dir = _PS_ROOT_DIR_ . '/var/ghost-monitor';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
            @file_put_contents($dir . '/.htaccess', "Require all denied\nDeny from all\n");
        }
        return $dir . '/events.jsonl';
    }

    private static function clean($s)
    {
        return substr(preg_replace('/[\x00-\x1F\x7F]/', ' ', (string) $s), 0, 200);
    }

    private function emit($category, $action, $outcome, $user, $message, $detection = '')
    {
        $ip = isset($_SERVER['REMOTE_ADDR']) && filter_var($_SERVER['REMOTE_ADDR'], FILTER_VALIDATE_IP) ? $_SERVER['REMOTE_ADDR'] : '';
        $host = strtolower((string) Tools::getShopDomainSsl());
        $e = [
            'id' => 'ps-' . bin2hex(random_bytes(8)),
            'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
            'hostname' => $host !== '' ? $host : 'prestashop',
            'category' => $category, 'action' => $action, 'outcome' => $outcome,
            'user' => self::clean($user), 'process' => 'prestashop', 'src_ip' => $ip,
            'message' => self::clean($message),
        ];
        if ($detection !== '') {
            $e['detection'] = $detection;
            $e['severity'] = 'medium';
        }
        @file_put_contents($this->path(), json_encode($e, JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND | LOCK_EX);
    }

    public function hookActionAdminLoginControllerLoginAfter($params)
    {
        $emp = isset($params['employee']) ? $params['employee'] : null;
        $this->emit('auth', 'admin.login', 'success', $emp ? $emp->email : '', 'back-office login');
    }

    public function hookActionObjectEmployeeAddAfter($params)
    {
        $emp = isset($params['object']) ? $params['object'] : null;
        $this->emit('config', 'account.create', 'success', $emp ? $emp->email : '', 'employee account created', 'prestashop-new-employee');
    }

    public function hookActionModuleInstallAfter($params)
    {
        $m = isset($params['object']) ? $params['object'] : null;
        $this->emit('config', 'module.install', 'success', '', 'module installed: ' . ($m ? $m->name : '?'));
    }
}
