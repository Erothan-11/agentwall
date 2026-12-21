<?php
// Copyright (c) 2026 Fran Rudes (@Erothan-11)
// SPDX-License-Identifier: GPL-3.0-or-later
/*
 * Plugin Name: agentwall vpatch bridge
 * Description: Denies the requests listed by agentwall vpatch (vpatch-wordpress.json) inside WordPress, where request bodies, encoded parameter names and REST routes are already decoded.
 * Version: 0.1.0
 * License: GPL-3.0-or-later
 *
 * Install: copy this file to wp-content/mu-plugins/ and let 'agentwall vpatch
 * apply' write vpatch-wordpress.json ([apply] targets = ... wordpress) into
 * wp-content/agentwall/, or define AGENTWALL_VPATCH_RULES in wp-config.php
 * with the path of the file. Without the file, or with an unreadable one,
 * the plugin does nothing.
 *
 * It only sees requests that load WordPress. A plugin's own PHP file
 * requested directly never reaches it: keep the nginx/Apache rules as well.
 */

if (!defined('ABSPATH')) {
    exit;
}

function agentwall_vpatch_rules() {
    static $rules = null;
    if ($rules !== null) {
        return $rules;
    }
    $rules = array();
    $file = defined('AGENTWALL_VPATCH_RULES') ? AGENTWALL_VPATCH_RULES : WP_CONTENT_DIR . '/agentwall/vpatch-wordpress.json';
    if (!is_readable($file) || filesize($file) > 4 * 1024 * 1024) {
        return $rules;
    }
    $doc = json_decode((string) file_get_contents($file), true);
    if (!is_array($doc) || !isset($doc['rules']) || !is_array($doc['rules'])) {
        return $rules;
    }
    $now = time();
    foreach ($doc['rules'] as $r) {
        if (!is_array($r) || empty($r['id'])) {
            continue;
        }
        if (!empty($r['expires'])) {
            $t = strtotime($r['expires']);
            if ($t !== false && $t <= $now) {
                continue;
            }
        }
        $rules[] = $r;
    }
    return $rules;
}

/* '*' matches any run of characters; the rest is literal; case-insensitive. */
function agentwall_vpatch_glob($pattern, $value) {
    $parts = array();
    foreach (explode('*', (string) $pattern) as $p) {
        $parts[] = preg_quote($p, '#');
    }
    return (bool) preg_match('#^' . implode('.*', $parts) . '$#is', (string) $value);
}

function agentwall_vpatch_param($params, $name, $value) {
    if (!is_array($params) || !array_key_exists($name, $params)) {
        return false;
    }
    if ($value === null) {
        return true;
    }
    $vals = is_array($params[$name]) ? $params[$name] : array($params[$name]);
    foreach ($vals as $v) {
        if (is_scalar($v) && agentwall_vpatch_glob($value, $v)) {
            return true;
        }
    }
    return false;
}

/* The decoded path with '//' collapsed and '.' and '..' segments resolved. */
function agentwall_vpatch_path() {
    $uri = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '/';
    $path = (string) parse_url($uri, PHP_URL_PATH);
    $path = rawurldecode($path);
    $out = array();
    foreach (explode('/', $path) as $seg) {
        if ($seg === '' || $seg === '.') {
            continue;
        }
        if ($seg === '..') {
            array_pop($out);
            continue;
        }
        $out[] = $seg;
    }
    return '/' . implode('/', $out) . (substr($path, -1) === '/' && $out ? '/' : '');
}

function agentwall_vpatch_body() {
    $args = $_POST;
    $ctype = isset($_SERVER['CONTENT_TYPE']) ? strtolower((string) $_SERVER['CONTENT_TYPE']) : '';
    if (strpos($ctype, 'json') !== false) {
        $raw = file_get_contents('php://input', false, null, 0, 1024 * 1024);
        $doc = json_decode((string) $raw, true);
        if (is_array($doc)) {
            $args = array_merge($args, $doc);
        }
    }
    return $args;
}

function agentwall_vpatch_norm_route($route) {
    $route = '/' . trim(rawurldecode((string) $route), '/');
    return strtolower(preg_replace('#/+#', '/', $route));
}

/* The id of the first rule that matches, or ''. $route: a REST route when known. */
function agentwall_vpatch_match($route = null) {
    $method = isset($_SERVER['REQUEST_METHOD']) ? strtoupper((string) $_SERVER['REQUEST_METHOD']) : 'GET';
    $path = agentwall_vpatch_path();
    $query = $_GET;
    $all = null;
    if ($route === null && isset($_GET['rest_route'])) {
        $route = (string) $_GET['rest_route'];
    }
    if ($route === null && preg_match('#^/wp-json(/.*)?$#i', $path, $m)) {
        $route = isset($m[1]) ? $m[1] : '/';
    }
    $route = $route === null ? null : agentwall_vpatch_norm_route($route);
    foreach (agentwall_vpatch_rules() as $r) {
        if (!empty($r['methods']) && !in_array($method, $r['methods'], true)) {
            continue;
        }
        $where = false;
        foreach (isset($r['paths']) ? $r['paths'] : array() as $rx) {
            if (@preg_match('#' . str_replace('#', '\\#', $rx) . '#i', $path)) {
                $where = true;
                break;
            }
        }
        if (!$where && $route !== null) {
            foreach (isset($r['routes']) ? $r['routes'] : array() as $want) {
                if (agentwall_vpatch_norm_route($want) === $route) {
                    $where = true;
                    break;
                }
            }
        }
        if (!$where) {
            continue;
        }
        $ok = true;
        foreach (isset($r['query']) ? $r['query'] : array() as $pair) {
            if (!agentwall_vpatch_param($query, $pair[0], $pair[1])) {
                $ok = false;
                break;
            }
        }
        if ($ok && !empty($r['args'])) {
            if ($all === null) {
                $all = array_merge(agentwall_vpatch_body(), $_GET);
            }
            foreach ($r['args'] as $pair) {
                if (!agentwall_vpatch_param($all, $pair[0], $pair[1])) {
                    $ok = false;
                    break;
                }
            }
        }
        if ($ok) {
            return (string) $r['id'];
        }
    }
    return '';
}

function agentwall_vpatch_deny($id) {
    if (function_exists('status_header')) {
        status_header(403);
    } else {
        header('HTTP/1.1 403 Forbidden');
    }
    header('Content-Type: text/plain; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-Agentwall-Vpatch: ' . preg_replace('/[^a-z0-9._-]/', '', $id));
    echo "Forbidden\n";
    exit;
}

$agentwall_vpatch_hit = agentwall_vpatch_match();
if ($agentwall_vpatch_hit !== '') {
    agentwall_vpatch_deny($agentwall_vpatch_hit);
}

/* REST requests again once WordPress has parsed the route, however it was written. */
add_filter('rest_pre_dispatch', function ($result, $server, $request) {
    $id = agentwall_vpatch_match($request->get_route());
    if ($id !== '') {
        return new WP_Error('agentwall_vpatch', 'Forbidden', array('status' => 403));
    }
    return $result;
}, 0, 3);
