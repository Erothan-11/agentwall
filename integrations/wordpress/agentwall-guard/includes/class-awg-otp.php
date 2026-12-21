<?php
/**
 * Second factor: existing 2FA plugins first, an emailed one-time code as fallback.
 *
 * When an account is asked for a second factor, a 2FA plugin that already
 * protects the user wins: the Two Factor plugin is detected, others answer
 * the 'agentwall_guard_second_factor' filter. Otherwise, and only when the
 * "email" option is on, the password step succeeds only together with a
 * six-digit code sent to the account's email address. The code is stored as
 * a hash in a transient for ten minutes and allows five tries.
 *
 * @package Agentwall_Guard
 */

/*
 * Copyright (c) 2026 Fran Rudes (@Erothan-11)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

defined( 'ABSPATH' ) || exit;

/**
 * One-time codes by email.
 */
final class AWG_Otp {

	const TTL   = 600;
	const TRIES = 5;

	/**
	 * Set when this request sent a code, so the form shows the code field.
	 *
	 * @var bool
	 */
	public static $pending = false;

	/**
	 * Whether another plugin already enforces a second factor for this user.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	public static function handled_elsewhere( $user ) {
		$handled = false;
		if ( class_exists( 'Two_Factor_Core' ) && method_exists( 'Two_Factor_Core', 'is_user_using_two_factor' ) ) {
			$handled = (bool) Two_Factor_Core::is_user_using_two_factor( $user->ID );
		}
		/**
		 * Filters whether a second factor is already enforced for this user by another plugin.
		 *
		 * Return true from a 2FA plugin integration when that plugin will
		 * challenge the user after the password step.
		 *
		 * @param bool    $handled Detected value.
		 * @param WP_User $user    User being logged in.
		 */
		return (bool) apply_filters( 'agentwall_guard_second_factor', $handled, $user );
	}

	/**
	 * Transient key for a user.
	 *
	 * @param int $user_id User ID.
	 * @return string
	 */
	private static function key( $user_id ) {
		return 'awg_otp_' . (int) $user_id;
	}

	/**
	 * Check the submitted code, or send one. Returns the user or an error.
	 *
	 * @param WP_User $user User whose password was right.
	 * @return WP_User|WP_Error
	 */
	public static function require_code( $user ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- the login form has no nonce; the code itself is the proof.
		$code = isset( $_POST['awg_code'] ) ? preg_replace( '/\D/', '', sanitize_text_field( wp_unslash( $_POST['awg_code'] ) ) ) : '';
		$st   = get_transient( self::key( $user->ID ) );
		if ( '' !== $code && is_array( $st ) ) {
			$st['tries'] = (int) $st['tries'] + 1;
			if ( $st['tries'] <= self::TRIES && hash_equals( (string) $st['hash'], self::hash( $user->ID, $code ) ) ) {
				delete_transient( self::key( $user->ID ) );
				AWG_Events::write(
					'second-factor',
					array(
						'account' => AWG_Events::h( 'account', $user->user_login ),
						'ok'      => true,
						'via'     => 'email-code',
					)
				);
				return $user;
			}
			set_transient( self::key( $user->ID ), $st, self::TTL );
			AWG_Events::write(
				'second-factor',
				array(
					'account' => AWG_Events::h( 'account', $user->user_login ),
					'ok'      => false,
					'via'     => 'email-code',
				)
			);
			self::$pending = true;
			return new WP_Error( 'awg_code_wrong', __( 'The code is not right or has expired. Check the latest email we sent and try again.', 'agentwall-guard' ) );
		}
		if ( ! is_array( $st ) ) {
			$plain = sprintf( '%06d', random_int( 0, 999999 ) );
			set_transient(
				self::key( $user->ID ),
				array(
					'hash'  => self::hash( $user->ID, $plain ),
					'tries' => 0,
				),
				self::TTL
			);
			wp_mail(
				$user->user_email,
				/* translators: %s: site name. */
				sprintf( __( '[%s] Your sign-in code', 'agentwall-guard' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ),
				/* translators: %s: six-digit code. */
				sprintf( __( "Someone is signing in to your account. If it is you, enter this code: %s\n\nIt expires in 10 minutes. If it is not you, change your password.", 'agentwall-guard' ), $plain )
			);
		}
		self::$pending = true;
		return new WP_Error( 'awg_code_sent', __( 'For your security we sent a sign-in code to your email address. Enter it below together with your password.', 'agentwall-guard' ) );
	}

	/**
	 * Keyed hash of a code for one user.
	 *
	 * @param int    $user_id User ID.
	 * @param string $code    Code.
	 * @return string
	 */
	private static function hash( $user_id, $code ) {
		return hash_hmac( 'sha256', 'otp|' . (int) $user_id . '|' . $code, wp_salt( 'auth' ) );
	}

	/**
	 * The code field, printed only after a code was sent in this request.
	 */
	public static function field() {
		if ( ! self::$pending ) {
			return;
		}
		echo '<p><label for="awg_code">' . esc_html__( 'Sign-in code from your email', 'agentwall-guard' ) . '</label>';
		echo '<input type="text" name="awg_code" id="awg_code" class="input" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]*" size="8" value="" /></p>';
	}
}
