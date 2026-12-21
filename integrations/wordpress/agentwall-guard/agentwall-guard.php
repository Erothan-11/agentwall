<?php
/**
 * Plugin Name:       agentwall guard
 * Plugin URI:        https://github.com/Erothan-11/agentwall
 * Description:       WordPress and WooCommerce bridge for agentwall guard: records logins, signups, password resets, checkouts and coupon attempts as JSON lines with hashed identifiers, and applies the decisions of 'agentwall guard' (delay, challenge, second factor, block). Log-only by default.
 * Version:           0.1.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            Fran Rudes
 * Author URI:        https://github.com/Erothan-11
 * License:           GPL-3.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-3.0.html
 * Text Domain:       agentwall-guard
 *
 * @package Agentwall_Guard
 */

/*
 * Copyright (c) 2026 Fran Rudes (@Erothan-11)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

defined( 'ABSPATH' ) || exit;

define( 'AWG_VERSION', '0.1.0' );
define( 'AWG_FILE', __FILE__ );
define( 'AWG_DIR', plugin_dir_path( __FILE__ ) );

require_once AWG_DIR . 'includes/class-awg-settings.php';
require_once AWG_DIR . 'includes/class-awg-ip.php';
require_once AWG_DIR . 'includes/class-awg-events.php';
require_once AWG_DIR . 'includes/class-awg-decisions.php';
require_once AWG_DIR . 'includes/class-awg-otp.php';
require_once AWG_DIR . 'includes/class-awg-guard.php';

register_activation_hook( __FILE__, 'awg_activate' );
register_deactivation_hook( __FILE__, 'awg_deactivate' );

/**
 * Activation: seed the settings and schedule the cleanup.
 */
function awg_activate() {
	add_option( AWG_Settings::OPTION, AWG_Settings::defaults(), '', 'yes' );
	if ( ! wp_next_scheduled( 'awg_daily_cleanup' ) ) {
		wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'awg_daily_cleanup' );
	}
}

/**
 * Deactivation: remove the scheduled event. Settings stay until uninstall.
 */
function awg_deactivate() {
	wp_clear_scheduled_hook( 'awg_daily_cleanup' );
}

/**
 * Daily cleanup: drop expired unblock overrides.
 */
function awg_daily_cleanup() {
	AWG_Decisions::prune_overrides();
}
add_action( 'awg_daily_cleanup', 'awg_daily_cleanup' );

AWG_Guard::boot();

if ( is_admin() ) {
	require_once AWG_DIR . 'includes/class-awg-admin.php';
	AWG_Admin::boot();
}

if ( defined( 'WP_CLI' ) && WP_CLI ) {
	require_once AWG_DIR . 'includes/class-awg-cli.php';
	WP_CLI::add_command( 'agentwall-guard', 'AWG_CLI' );
}
