<?php
/**
 * Remove every option, transient and scheduled event of the plugin.
 *
 * The event file is left in place: it may already have been read, and it is
 * the operator's to delete or rotate.
 *
 * @package Agentwall_Guard
 */

/*
 * Copyright (c) 2026 Fran Rudes (@Erothan-11)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

/**
 * Clean up one site.
 */
function awg_uninstall_site() {
	global $wpdb;

	delete_option( 'agentwall_guard_settings' );
	delete_option( 'agentwall_guard_overrides' );
	delete_option( 'agentwall_guard_secret' );
	wp_clear_scheduled_hook( 'awg_daily_cleanup' );

	// phpcs:disable WordPress.DB.DirectDatabaseQuery -- one-off cleanup of this plugin's own transients.
	$wpdb->query(
		$wpdb->prepare(
			"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
			$wpdb->esc_like( '_transient_awg_' ) . '%',
			$wpdb->esc_like( '_transient_timeout_awg_' ) . '%'
		)
	);
	// phpcs:enable
}

if ( is_multisite() ) {
	foreach ( get_sites( array( 'fields' => 'ids' ) ) as $awg_site_id ) {
		switch_to_blog( $awg_site_id );
		awg_uninstall_site();
		restore_current_blog();
	}
} else {
	awg_uninstall_site();
}
