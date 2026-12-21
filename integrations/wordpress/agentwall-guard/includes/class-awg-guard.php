<?php
/**
 * Hooks: what is recorded and where decisions are applied.
 *
 * Recorded (always, in both modes):
 *   login-failed, login-ok          wp_login_failed, wp_login, application passwords
 *   xmlrpc                          one event per XML-RPC request with the failed logins in it
 *   signup                          user_register
 *   reset-request                   lostpassword_post (known and unknown accounts)
 *   account-change                  profile_update (email, password), after_password_reset, address
 *   checkout                        classic and block checkout, with the payment outcome
 *   payment-method                  My account > Add payment method
 *   coupon                          applied or rejected codes (hash and shape only)
 *   second-factor                   the email code fallback
 *   decision                        what the plugin did or, in log-only mode, would have done
 *
 * Applied (only in enforce mode): delay (capped sleep), challenge (a signed
 * form token that must be at least two seconds old), second factor (2FA
 * plugin or emailed code) and block, with a generic message. Decisions come
 * from the agentwall decision file and from local counters.
 *
 * @package Agentwall_Guard
 */

/*
 * Copyright (c) 2026 Fran Rudes (@Erothan-11)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

defined( 'ABSPATH' ) || exit;

/**
 * The bridge.
 */
final class AWG_Guard {

	/**
	 * Settings for this request.
	 *
	 * @var array
	 */
	private static $s = array();

	/**
	 * Failed logins inside this XML-RPC request.
	 *
	 * @var array
	 */
	private static $xmlrpc = array(
		'failures' => 0,
		'accounts' => array(),
	);

	/**
	 * Checkout attempt of this request.
	 *
	 * @var array|null
	 */
	private static $order = null;

	/**
	 * Add-payment-method attempt of this request: null, or whether it succeeded.
	 *
	 * @var bool|null
	 */
	private static $pm = null;

	/**
	 * Whether this request is applying a coupon.
	 *
	 * @var bool
	 */
	private static $applying = false;

	/**
	 * Coupon codes already recorded in this request.
	 *
	 * @var array
	 */
	private static $coupons = array();

	/**
	 * Areas whose decision was already recorded in this request.
	 *
	 * @var array
	 */
	private static $logged = array();

	/**
	 * Whether this request already slept.
	 *
	 * @var bool
	 */
	private static $slept = false;

	/**
	 * Register the hooks unless disabled.
	 */
	public static function boot() {
		if ( defined( 'AGENTWALL_GUARD_DISABLE' ) && AGENTWALL_GUARD_DISABLE ) {
			return;
		}
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() ) {
			return;
		}
		self::$s = AWG_Settings::get();

		add_filter( 'authenticate', array( __CLASS__, 'check_login' ), 30, 3 );
		add_filter( 'authenticate', array( __CLASS__, 'check_second_factor' ), 99, 1 );
		add_action( 'wp_login_failed', array( __CLASS__, 'on_login_failed' ), 10, 2 );
		add_action( 'wp_login', array( __CLASS__, 'on_login' ), 10, 2 );
		add_action( 'application_password_failed_authentication', array( __CLASS__, 'on_app_password_failed' ), 10, 0 );
		add_action( 'user_register', array( __CLASS__, 'on_signup' ), 10, 1 );
		add_filter( 'registration_errors', array( __CLASS__, 'check_signup' ), 10, 3 );
		add_filter( 'woocommerce_registration_errors', array( __CLASS__, 'check_signup' ), 10, 3 );
		add_action( 'lostpassword_post', array( __CLASS__, 'on_lostpassword' ), 10, 2 );
		add_action( 'profile_update', array( __CLASS__, 'on_profile_update' ), 10, 2 );
		add_action( 'after_password_reset', array( __CLASS__, 'on_password_reset' ), 10, 1 );
		add_action( 'woocommerce_customer_save_address', array( __CLASS__, 'on_address' ), 10, 1 );

		foreach ( array( 'login_form', 'register_form', 'lostpassword_form', 'woocommerce_login_form', 'woocommerce_register_form', 'woocommerce_lostpassword_form', 'woocommerce_review_order_before_submit', 'woocommerce_add_payment_method_form_bottom' ) as $hook ) {
			add_action( $hook, array( __CLASS__, 'challenge_field' ) );
		}
		add_action( 'login_form', array( 'AWG_Otp', 'field' ) );
		add_action( 'woocommerce_login_form', array( 'AWG_Otp', 'field' ) );

		add_action( 'woocommerce_checkout_process', array( __CLASS__, 'check_checkout' ) );
		add_action( 'woocommerce_checkout_order_processed', array( __CLASS__, 'on_order' ), 10, 3 );
		add_action( 'woocommerce_store_api_checkout_order_processed', array( __CLASS__, 'on_store_order' ), 10, 1 );
		add_filter( 'woocommerce_payment_successful_result', array( __CLASS__, 'on_payment_success' ), 10, 2 );
		add_action( 'woocommerce_rest_checkout_process_payment_with_context', array( __CLASS__, 'on_store_payment' ), 1000, 2 );
		add_filter( 'rest_pre_dispatch', array( __CLASS__, 'check_store_api' ), 5, 3 );
		add_filter( 'woocommerce_add_payment_method_form_is_valid', array( __CLASS__, 'check_payment_method' ), 99 );
		add_action( 'woocommerce_new_payment_token', array( __CLASS__, 'on_payment_token' ), 10, 0 );
		add_action( 'wc_ajax_apply_coupon', array( __CLASS__, 'check_coupon_ajax' ), 1 );
		add_action( 'wp_loaded', array( __CLASS__, 'check_coupon_form' ), 19 );
		add_action( 'woocommerce_applied_coupon', array( __CLASS__, 'on_coupon_applied' ) );
		add_filter( 'woocommerce_coupon_error', array( __CLASS__, 'on_coupon_error' ), 10, 3 );

		add_action( 'shutdown', array( __CLASS__, 'on_shutdown' ) );
	}

	// ----- helpers -----

	/**
	 * Whether the plugin acts, or only records.
	 *
	 * @return bool
	 */
	public static function enforcing() {
		return 'enforce' === self::$s['mode'];
	}

	/**
	 * Pseudonym of the WooCommerce session, '' outside WooCommerce.
	 *
	 * @return string
	 */
	public static function session() {
		if ( function_exists( 'WC' ) && WC()->session && method_exists( WC()->session, 'get_customer_id' ) ) {
			return AWG_Events::h( 'session', (string) WC()->session->get_customer_id() );
		}
		return '';
	}

	/**
	 * Account pseudonym of a submitted login name or email: the user_login when the user exists.
	 *
	 * @param string $submitted What was typed.
	 * @return array{0:string,1:bool} Hash and whether the user exists.
	 */
	private static function account_of( $submitted ) {
		$submitted = trim( (string) $submitted );
		if ( '' === $submitted ) {
			return array( '', false );
		}
		$user = get_user_by( 'login', $submitted );
		if ( ! $user && is_email( $submitted ) ) {
			$user = get_user_by( 'email', $submitted );
		}
		return $user ? array( AWG_Events::h( 'account', $user->user_login ), true ) : array( AWG_Events::h( 'account', $submitted ), false );
	}

	/**
	 * How the login was attempted.
	 *
	 * @return string
	 */
	private static function via() {
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return 'xmlrpc';
		}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return 'rest';
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- only the presence of the field is read.
		return isset( $_POST['woocommerce-login-nonce'] ) ? 'wc' : 'form';
	}

	/**
	 * Whether staff uses this account (never acted on by the scorer).
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	private static function is_staff( $user ) {
		return user_can( $user, 'edit_posts' ) || user_can( $user, 'manage_woocommerce' ) || user_can( $user, 'edit_shop_orders' );
	}

	/**
	 * Whether the current request must never be slowed or blocked.
	 *
	 * @param string $ip Address.
	 * @return bool
	 */
	private static function exempt( $ip ) {
		/**
		 * Filters whether a request is exempt from every decision.
		 *
		 * @param bool   $exempt False by default.
		 * @param string $ip     Client address.
		 */
		return '' === $ip || (bool) apply_filters( 'agentwall_guard_exempt', false, $ip );
	}

	/**
	 * Sleep once per request, never longer than the configured maximum.
	 */
	private static function tarpit() {
		if ( self::$slept ) {
			return;
		}
		self::$slept = true;
		$d           = AWG_Decisions::data();
		$want        = isset( $d['delay_seconds'] ) ? (float) $d['delay_seconds'] : (float) self::$s['delay_seconds'];
		$cap         = min( (float) self::$s['delay_max'], isset( $d['delay_max'] ) ? (float) $d['delay_max'] : 15.0, 15.0 );
		$secs        = max( 0.0, min( $want, $cap ) );
		if ( $secs > 0 ) {
			usleep( (int) ( $secs * 1000000 ) );
		}
	}

	/**
	 * Decide what to do in one area. Records the decision; acts only in enforce mode.
	 *
	 * @param string $area    login, checkout, payment-method, coupon, signup or reset.
	 * @param string $account Account hash.
	 * @param string $session Session hash.
	 * @param string $domain  Email domain hash.
	 * @param bool   $can_challenge Whether a form token can be checked here.
	 * @return string '' to go on, 'block', 'challenge' or 'second-factor'.
	 */
	public static function decide( $area, $account = '', $session = '', $domain = '', $can_challenge = true ) {
		$ip = AWG_Ip::client();
		if ( self::exempt( $ip ) ) {
			return '';
		}
		$v      = AWG_Decisions::verdict( $area, $ip, $account, $session, $domain );
		$action = $v['action'];
		if ( '' === $action ) {
			return '';
		}
		if ( 'second-factor' === $action && 'login' !== $area ) {
			$action = 'challenge';
		}
		if ( 'challenge' === $action && ! $can_challenge ) {
			$action = 'delay';
		}
		$outcome = $action;
		if ( 'challenge' === $action && self::challenge_passed() ) {
			$outcome = 'passed';
		}
		// A second factor is recorded where it is applied, after the password check.
		if ( 'second-factor' !== $action && ! isset( self::$logged[ $area ] ) ) {
			self::$logged[ $area ] = true;
			AWG_Events::write(
				'decision',
				array(
					'area'    => $area,
					'action'  => $action,
					'outcome' => $outcome,
					'why'     => $v['why'],
					'applied' => self::enforcing(),
					'account' => $account,
					'session' => $session,
				)
			);
		}
		if ( ! self::enforcing() ) {
			return '';
		}
		if ( 'delay' === $action ) {
			self::tarpit();
			return '';
		}
		if ( 'challenge' === $action ) {
			if ( 'passed' === $outcome ) {
				return '';
			}
			self::tarpit();
			return 'challenge';
		}
		return $action;
	}

	/**
	 * Generic refusal text: says nothing about why.
	 *
	 * @return string
	 */
	public static function message() {
		return __( 'Sorry, this request could not be completed right now. Please try again later or contact us.', 'agentwall-guard' );
	}

	/**
	 * Text when a form token was missing or too fresh.
	 *
	 * @return string
	 */
	public static function challenge_message() {
		return __( 'Please reload the page and submit the form again.', 'agentwall-guard' );
	}

	// ----- challenge -----

	/**
	 * A signed token of the time the form was shown.
	 *
	 * @param int $t Time.
	 * @return string
	 */
	private static function token( $t ) {
		return $t . '.' . substr( hash_hmac( 'sha256', 'challenge|' . $t . '|' . AWG_Ip::client(), AWG_Events::key() . wp_salt( 'nonce' ) ), 0, 32 );
	}

	/**
	 * Print the hidden token field in the forms that can be challenged.
	 */
	public static function challenge_field() {
		echo '<input type="hidden" name="awg_t" value="' . esc_attr( self::token( time() ) ) . '" />';
	}

	/**
	 * Whether the submitted form carries a valid, used-once token at least two seconds old.
	 *
	 * @return bool
	 */
	public static function challenge_passed() {
		/**
		 * Filters the challenge result, for CAPTCHA or proof-of-work plugins.
		 *
		 * Return true or false to decide; null keeps the built-in form token check.
		 *
		 * @param bool|null $passed Null by default.
		 */
		$passed = apply_filters( 'agentwall_guard_challenge_passed', null );
		if ( null !== $passed ) {
			return (bool) $passed;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- the token is its own signed proof.
		$tok = isset( $_POST['awg_t'] ) ? sanitize_text_field( wp_unslash( $_POST['awg_t'] ) ) : '';
		if ( ! preg_match( '/^(\d{9,11})\.[0-9a-f]{32}$/', $tok, $m ) ) {
			return false;
		}
		$age = time() - (int) $m[1];
		if ( $age < 2 || $age > 12 * HOUR_IN_SECONDS || ! hash_equals( self::token( (int) $m[1] ), $tok ) ) {
			return false;
		}
		$used = 'awg_tok_' . substr( md5( $tok ), 0, 20 );
		if ( get_transient( $used ) ) {
			return false;
		}
		set_transient( $used, 1, 12 * HOUR_IN_SECONDS );
		return true;
	}

	// ----- logins -----

	/**
	 * Address-level decisions on login, and the XML-RPC batch cap.
	 *
	 * @param WP_User|WP_Error|null $user     Result so far.
	 * @param string                $username Submitted login.
	 * @param string                $password Submitted password.
	 * @return WP_User|WP_Error|null
	 */
	public static function check_login( $user, $username, $password ) {
		if ( '' === (string) $username && '' === (string) $password ) {
			return $user;
		}
		$limit = (int) self::$s['xmlrpc_batch_limit'];
		if ( 'xmlrpc' === self::via() && $limit > 0 && self::$xmlrpc['failures'] >= $limit ) {
			if ( self::enforcing() ) {
				return new WP_Error( 'awg_blocked', self::message() );
			}
		}
		list( $account ) = self::account_of( $username );
		$r               = self::decide( 'login', $account, self::session(), '', in_array( self::via(), array( 'form', 'wc' ), true ) );
		if ( 'block' === $r ) {
			return new WP_Error( 'awg_blocked', self::message() );
		}
		if ( 'challenge' === $r ) {
			return new WP_Error( 'awg_challenge', self::challenge_message() );
		}
		return $user;
	}

	/**
	 * Account-level second factor, after the password was checked.
	 *
	 * @param WP_User|WP_Error|null $user Result so far.
	 * @return WP_User|WP_Error|null
	 */
	public static function check_second_factor( $user ) {
		if ( ! $user instanceof WP_User ) {
			return $user;
		}
		$account = AWG_Events::h( 'account', $user->user_login );
		$e       = AWG_Decisions::entry( 'accounts', $account, 'login' );
		if ( null === $e || 'second-factor' !== $e['action'] || self::exempt( AWG_Ip::client() ) || AWG_Decisions::overridden( AWG_Ip::client() ) ) {
			return $user;
		}
		$elsewhere = AWG_Otp::handled_elsewhere( $user );
		$how       = $elsewhere ? 'other-plugin' : ( 'email' === self::$s['second_factor'] ? 'email-code' : 'delay' );
		AWG_Events::write(
			'decision',
			array(
				'area'    => 'login',
				'action'  => 'second-factor',
				'outcome' => $how,
				'why'     => $e['why'],
				'applied' => self::enforcing(),
				'account' => $account,
			)
		);
		if ( ! self::enforcing() || $elsewhere ) {
			return $user;
		}
		if ( 'email-code' === $how ) {
			return AWG_Otp::require_code( $user );
		}
		self::tarpit();
		return $user;
	}

	/**
	 * Record a failed login.
	 *
	 * @param string        $username Submitted login.
	 * @param WP_Error|null $error    Why it failed (WordPress 5.4+).
	 */
	public static function on_login_failed( $username, $error = null ) {
		$code = is_wp_error( $error ) ? $error->get_error_code() : '';
		if ( in_array( $code, array( 'awg_code_sent', 'awg_code_wrong' ), true ) ) {
			return;  // The password was right; the second factor is recorded on its own.
		}
		list( $account, $exists ) = self::account_of( $username );
		$reasons                  = array(
			'invalid_username'   => 'unknown-user',
			'invalid_email'      => 'unknown-user',
			'incorrect_password' => 'bad-password',
			'awg_blocked'        => 'blocked',
			'awg_challenge'      => 'challenge',
		);
		$reason                   = isset( $reasons[ $code ] ) ? $reasons[ $code ] : ( $exists ? 'failed' : 'unknown-user' );
		$ip                       = AWG_Ip::client();
		AWG_Decisions::bump( 'f', $ip );
		if ( 'xmlrpc' === self::via() ) {
			++self::$xmlrpc['failures'];
			if ( '' !== $account && count( self::$xmlrpc['accounts'] ) < 50 ) {
				self::$xmlrpc['accounts'][ $account ] = true;
			}
			return;
		}
		AWG_Events::write(
			'login-failed',
			array(
				'account' => $account,
				'reason'  => $reason,
				'via'     => self::via(),
				'session' => self::session(),
			)
		);
	}

	/**
	 * Record a good login.
	 *
	 * @param string  $user_login Login.
	 * @param WP_User $user       User.
	 */
	public static function on_login( $user_login, $user = null ) {
		$user = $user instanceof WP_User ? $user : get_user_by( 'login', $user_login );
		if ( ! $user ) {
			return;
		}
		AWG_Events::write(
			'login-ok',
			array(
				'account' => AWG_Events::h( 'account', $user->user_login ),
				'via'     => self::via(),
				'device'  => AWG_Events::device(),
				'staff'   => self::is_staff( $user ) ? true : null,
				'session' => self::session(),
			)
		);
	}

	/**
	 * Record a failed application password.
	 */
	public static function on_app_password_failed() {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only hashed.
		$user                     = isset( $_SERVER['PHP_AUTH_USER'] ) ? (string) wp_unslash( $_SERVER['PHP_AUTH_USER'] ) : '';
		list( $account, $exists ) = self::account_of( $user );
		AWG_Decisions::bump( 'f', AWG_Ip::client() );
		AWG_Events::write(
			'login-failed',
			array(
				'account' => $account,
				'reason'  => $exists ? 'bad-password' : 'unknown-user',
				'via'     => 'app-password',
			)
		);
	}

	// ----- accounts -----

	/**
	 * Record a new account.
	 *
	 * @param int $user_id User ID.
	 */
	public static function on_signup( $user_id ) {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}
		$domain = AWG_Events::domain_of( $user->user_email );
		AWG_Events::write(
			'signup',
			array(
				'account'    => AWG_Events::h( 'account', $user->user_login ),
				'domain'     => AWG_Events::h( 'domain', $domain ),
				'mailbox'    => AWG_Events::h( 'mailbox', $user->user_email ),
				'disposable' => AWG_Events::is_disposable( $domain ),
				'session'    => self::session(),
			)
		);
	}

	/**
	 * Refuse a signup from a flagged address, network or email domain.
	 *
	 * @param WP_Error $errors Errors so far.
	 * @param string   $login  Submitted login.
	 * @param string   $email  Submitted email.
	 * @return WP_Error
	 */
	public static function check_signup( $errors, $login, $email ) {
		$r = self::decide( 'signup', '', self::session(), AWG_Events::h( 'domain', AWG_Events::domain_of( $email ) ) );
		if ( 'block' === $r ) {
			$errors->add( 'awg_blocked', self::message() );
		} elseif ( 'challenge' === $r ) {
			$errors->add( 'awg_challenge', self::challenge_message() );
		}
		return $errors;
	}

	/**
	 * Record a password reset request, and refuse it when flagged.
	 *
	 * @param WP_Error      $errors    Errors so far.
	 * @param WP_User|false $user_data User, false when unknown (WordPress 5.4+).
	 */
	public static function on_lostpassword( $errors, $user_data = false ) {
		if ( $user_data instanceof WP_User ) {
			$account = AWG_Events::h( 'account', $user_data->user_login );
			$known   = true;
		} else {
			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- core form without a nonce; only hashed.
			$typed                   = isset( $_POST['user_login'] ) ? sanitize_text_field( wp_unslash( $_POST['user_login'] ) ) : '';
			list( $account, $known ) = self::account_of( $typed );
		}
		AWG_Events::write(
			'reset-request',
			array(
				'account' => $account,
				'known'   => (bool) $known,
			)
		);
		$r = self::decide( 'reset', $account );
		if ( is_wp_error( $errors ) && 'block' === $r ) {
			$errors->add( 'awg_blocked', self::message() );
		} elseif ( is_wp_error( $errors ) && 'challenge' === $r ) {
			$errors->add( 'awg_challenge', self::challenge_message() );
		}
	}

	/**
	 * Record email and password changes.
	 *
	 * @param int     $user_id  User ID.
	 * @param WP_User $old_user User before the change.
	 */
	public static function on_profile_update( $user_id, $old_user = null ) {
		$new = get_userdata( $user_id );
		if ( ! $new || ! $old_user instanceof WP_User ) {
			return;
		}
		$what = array();
		if ( strtolower( $new->user_email ) !== strtolower( $old_user->user_email ) ) {
			$what[] = 'email';
		}
		if ( $new->user_pass !== $old_user->user_pass ) {
			$what[] = 'password';
		}
		if ( $what ) {
			self::change( $new, implode( ',', $what ) );
		}
	}

	/**
	 * Record a password set through the reset link.
	 *
	 * @param WP_User $user User.
	 */
	public static function on_password_reset( $user ) {
		if ( $user instanceof WP_User ) {
			self::change( $user, 'password' );
		}
	}

	/**
	 * Record a changed WooCommerce address.
	 *
	 * @param int $user_id User ID.
	 */
	public static function on_address( $user_id ) {
		$user = get_userdata( $user_id );
		if ( $user ) {
			self::change( $user, 'address' );
		}
	}

	/**
	 * Write an account-change event.
	 *
	 * @param WP_User $user User.
	 * @param string  $what What changed.
	 */
	private static function change( $user, $what ) {
		AWG_Events::write(
			'account-change',
			array(
				'account' => AWG_Events::h( 'account', $user->user_login ),
				'what'    => $what,
			)
		);
	}

	// ----- checkout and payment methods -----

	/**
	 * Classic checkout: refuse before the order is created.
	 */
	public static function check_checkout() {
		$r = self::decide( 'checkout', self::current_account(), self::session() );
		if ( 'block' === $r ) {
			wc_add_notice( self::message(), 'error' );
		} elseif ( 'challenge' === $r ) {
			wc_add_notice( self::challenge_message(), 'error' );
		}
	}

	/**
	 * Hash of the logged-in user, '' for guests.
	 *
	 * @return string
	 */
	private static function current_account() {
		$u = wp_get_current_user();
		return ( $u && $u->exists() ) ? AWG_Events::h( 'account', $u->user_login ) : '';
	}

	/**
	 * Classic checkout: an order was created; its outcome is written at shutdown.
	 *
	 * @param int   $order_id Order ID.
	 * @param array $posted   Posted data.
	 * @param mixed $order    Order.
	 */
	public static function on_order( $order_id, $posted = array(), $order = null ) {
		self::$order = array(
			'id'  => (int) $order_id,
			'ok'  => null,
			'via' => 'classic',
		);
	}

	/**
	 * Block checkout: an order was created.
	 *
	 * @param WC_Order $order Order.
	 */
	public static function on_store_order( $order ) {
		if ( is_object( $order ) && method_exists( $order, 'get_id' ) ) {
			self::$order = array(
				'id'  => (int) $order->get_id(),
				'ok'  => null,
				'via' => 'store-api',
			);
		}
	}

	/**
	 * Classic checkout: the gateway reported success.
	 *
	 * @param array $result   Gateway result.
	 * @param int   $order_id Order ID.
	 * @return array
	 */
	public static function on_payment_success( $result, $order_id ) {
		if ( is_array( self::$order ) && (int) $order_id === self::$order['id'] ) {
			self::$order['ok'] = true;
		}
		return $result;
	}

	/**
	 * Block checkout: the payment result.
	 *
	 * @param mixed $context Payment context.
	 * @param mixed $result  PaymentResult.
	 */
	public static function on_store_payment( $context, $result ) {
		if ( is_array( self::$order ) && is_object( $result ) && method_exists( $result, 'get_status' ) ) {
			$st                = $result->get_status();
			self::$order['ok'] = ( 'success' === $st || 'pending' === $st );
		}
	}

	/**
	 * Store API: checkout and coupon routes, before WooCommerce handles them.
	 *
	 * @param mixed           $result  Response so far.
	 * @param WP_REST_Server  $server  Server.
	 * @param WP_REST_Request $request Request.
	 * @return mixed
	 */
	public static function check_store_api( $result, $server, $request ) {
		if ( null !== $result || ! is_object( $request ) || 'POST' !== $request->get_method() ) {
			return $result;
		}
		$route = (string) $request->get_route();
		if ( preg_match( '#^/wc/store(?:/v\d+)?/checkout/?$#', $route ) ) {
			$r = self::decide( 'checkout', self::current_account(), self::session(), '', false );
			if ( 'block' === $r ) {
				return new WP_Error( 'awg_blocked', self::message(), array( 'status' => 403 ) );
			}
		} elseif ( preg_match( '#^/wc/store(?:/v\d+)?/cart/apply-coupon/?$#', $route ) ) {
			self::$applying = true;
			AWG_Decisions::bump( 'c', AWG_Ip::client() );
			$r = self::decide( 'coupon', self::current_account(), self::session(), '', false );
			if ( 'block' === $r ) {
				return new WP_Error( 'awg_blocked', self::message(), array( 'status' => 429 ) );
			}
		}
		return $result;
	}

	/**
	 * Add payment method: record the attempt and refuse it when flagged.
	 *
	 * @param bool $valid Valid so far.
	 * @return bool
	 */
	public static function check_payment_method( $valid ) {
		if ( ! $valid ) {
			return $valid;
		}
		self::$pm = false;
		$r        = self::decide( 'payment-method', self::current_account(), self::session() );
		if ( 'block' === $r || 'challenge' === $r ) {
			wc_add_notice( 'block' === $r ? self::message() : self::challenge_message(), 'error' );
			return false;
		}
		return $valid;
	}

	/**
	 * A payment token was saved: the attempt succeeded.
	 */
	public static function on_payment_token() {
		if ( false === self::$pm ) {
			self::$pm = true;
		}
	}

	// ----- coupons -----

	/**
	 * AJAX coupon: count and maybe refuse.
	 */
	public static function check_coupon_ajax() {
		self::$applying = true;
		AWG_Decisions::bump( 'c', AWG_Ip::client() );
		if ( 'block' === self::decide( 'coupon', self::current_account(), self::session(), '', false ) ) {
			wc_add_notice( self::message(), 'error' );
			wc_print_notices();
			wp_die();
		}
	}

	/**
	 * Cart form coupon: count and maybe refuse.
	 */
	public static function check_coupon_form() {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- WooCommerce checks the nonce; only presence is read here.
		if ( empty( $_POST['apply_coupon'] ) || empty( $_POST['coupon_code'] ) || ! function_exists( 'wc_add_notice' ) ) {
			return;
		}
		self::$applying = true;
		AWG_Decisions::bump( 'c', AWG_Ip::client() );
		if ( 'block' === self::decide( 'coupon', self::current_account(), self::session(), '', false ) ) {
			wc_add_notice( self::message(), 'error' );
			add_filter( 'woocommerce_coupon_code', '__return_empty_string', 999 );
		}
	}

	/**
	 * Record a coupon applied.
	 *
	 * @param string $code Code.
	 */
	public static function on_coupon_applied( $code ) {
		self::coupon( (string) $code, true );
	}

	/**
	 * Record a coupon rejected while applying.
	 *
	 * @param string $err      Message.
	 * @param int    $err_code Code.
	 * @param mixed  $coupon   Coupon.
	 * @return string
	 */
	public static function on_coupon_error( $err, $err_code, $coupon = null ) {
		if ( self::$applying && is_object( $coupon ) && method_exists( $coupon, 'get_code' ) ) {
			self::coupon( (string) $coupon->get_code(), false );
		}
		return $err;
	}

	/**
	 * Write one coupon event per code and request.
	 *
	 * @param string $code  Code.
	 * @param bool   $valid Whether it applied.
	 */
	private static function coupon( $code, $valid ) {
		$h = AWG_Events::h( 'coupon', $code );
		if ( '' === $h || isset( self::$coupons[ $h ] ) ) {
			return;
		}
		self::$coupons[ $h ] = true;
		AWG_Events::write(
			'coupon',
			array(
				'code'    => $h,
				'shape'   => AWG_Events::code_shape( $code ),
				'valid'   => (bool) $valid,
				'session' => self::session(),
				'account' => self::current_account(),
			)
		);
	}

	// ----- end of request -----

	/**
	 * Write what is only known at the end of the request.
	 */
	public static function on_shutdown() {
		if ( self::$xmlrpc['failures'] > 0 ) {
			AWG_Events::write(
				'xmlrpc',
				array(
					'failures' => self::$xmlrpc['failures'],
					'accounts' => array_keys( self::$xmlrpc['accounts'] ),
				)
			);
		}
		if ( is_array( self::$order ) && function_exists( 'wc_get_order' ) ) {
			self::write_order();
		}
		if ( null !== self::$pm ) {
			AWG_Events::write(
				'payment-method',
				array(
					'ok'      => (bool) self::$pm,
					'session' => self::session(),
					'account' => self::current_account(),
				)
			);
		}
	}

	/**
	 * The checkout event, with the payment outcome.
	 */
	private static function write_order() {
		$order = wc_get_order( self::$order['id'] );
		if ( ! $order ) {
			return;
		}
		$status = $order->get_status();
		if ( in_array( $status, array( 'processing', 'completed', 'on-hold' ), true ) || $order->is_paid() ) {
			$result = 'ok';
		} elseif ( 'failed' === $status ) {
			$result = 'declined';
		} elseif ( true === self::$order['ok'] ) {
			$result = 'ok';
		} else {
			$result = 'store-api' === self::$order['via'] && null === self::$order['ok'] ? 'error' : 'declined';
		}
		/**
		 * Filters the payment method pseudonym source for an order, for gateways that expose
		 * a card or wallet fingerprint. Return '' when there is none. The value is hashed.
		 *
		 * @param string   $fingerprint Empty by default.
		 * @param WC_Order $order       Order.
		 */
		$pm = (string) apply_filters( 'agentwall_guard_payment_fingerprint', '', $order );
		/**
		 * Filters the gateway outcome code written with a declined payment (no card data).
		 *
		 * @param string   $code  Order status by default.
		 * @param WC_Order $order Order.
		 */
		$code = 'ok' === $result ? '' : (string) apply_filters( 'agentwall_guard_gateway_code', $status, $order );
		if ( 'ok' !== $result ) {
			AWG_Decisions::bump( 'd', AWG_Ip::client() );
			AWG_Decisions::bump( 'd', self::session() );
		}
		$u = $order->get_user();
		AWG_Events::write(
			'checkout',
			array(
				'result'   => $result,
				'code'     => substr( sanitize_key( $code ), 0, 64 ),
				'amount'   => round( (float) $order->get_total(), 2 ),
				'currency' => $order->get_currency(),
				'gateway'  => sanitize_key( $order->get_payment_method() ),
				'via'      => self::$order['via'],
				'session'  => self::session(),
				'account'  => $u ? AWG_Events::h( 'account', $u->user_login ) : '',
				'staff'    => ( $u && self::is_staff( $u ) ) ? true : null,
				'pm'       => AWG_Events::h( 'pm', $pm ),
			)
		);
	}
}
