<?php
/**
 * Pseudonyms and the JSON lines event file.
 *
 * Identifiers never leave this class in clear. Each one becomes
 * hmac-sha256( secret, purpose . "\0" . normalised value ), cut to 24 hex
 * characters, exactly as agentwall/guard/privacy.py computes it, so the
 * scorer and 'agentwall guard hash' agree with the bridge. The secret is
 * the hex file made by 'agentwall guard init' (setting "Secret file" or the
 * AGENTWALL_GUARD_SECRET_FILE constant); without one the plugin makes its
 * own and keeps it in a non-autoloaded option.
 *
 * Events use the agentwall event format with source "wp-guard". The file is
 * appended under an exclusive lock and rotated once to FILE.1 at max_bytes.
 *
 * @package Agentwall_Guard
 */

/*
 * Copyright (c) 2026 Fran Rudes (@Erothan-11)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

defined( 'ABSPATH' ) || exit;

/**
 * Hashing and event writing.
 */
final class AWG_Events {

	const SECRET_OPTION = 'agentwall_guard_secret';
	const HASH_HEX      = 24;

	/**
	 * Domains treated as disposable. Same list as agentwall/guard/config.py.
	 *
	 * @var string[]
	 */
	const DISPOSABLE = array(
		'10minutemail.com',
		'burnermail.io',
		'dispostable.com',
		'emailondeck.com',
		'fakeinbox.com',
		'getnada.com',
		'guerrillamail.com',
		'guerrillamail.net',
		'mailinator.com',
		'maildrop.cc',
		'mailnesia.com',
		'mintemail.com',
		'mohmal.com',
		'sharklasers.com',
		'spamgourmet.com',
		'temp-mail.org',
		'tempmail.dev',
		'tempr.email',
		'throwawaymail.com',
		'trashmail.com',
		'yopmail.com',
	);

	/**
	 * Cached secret for this request.
	 *
	 * @var string|null
	 */
	private static $key = null;

	/**
	 * Path of the secret file in use, or '' for the option.
	 *
	 * @return string
	 */
	public static function secret_path() {
		if ( defined( 'AGENTWALL_GUARD_SECRET_FILE' ) ) {
			return (string) AGENTWALL_GUARD_SECRET_FILE;
		}
		$s = AWG_Settings::get();
		return (string) $s['secret_file'];
	}

	/**
	 * The raw secret, read from the shared file or the plugin's own option.
	 *
	 * @return string Binary key, '' when none can be read or made.
	 */
	public static function key() {
		if ( null !== self::$key ) {
			return self::$key;
		}
		self::$key = '';
		$path      = self::secret_path();
		if ( '' !== $path ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a local secret file, not a URL.
			$hex = is_readable( $path ) ? trim( (string) file_get_contents( $path ) ) : '';
			if ( ctype_xdigit( $hex ) && strlen( $hex ) >= 32 && 0 === strlen( $hex ) % 2 ) {
				self::$key = hex2bin( $hex );
			}
			return self::$key;
		}
		$hex = (string) get_option( self::SECRET_OPTION, '' );
		if ( '' === $hex ) {
			$hex = bin2hex( random_bytes( 32 ) );
			add_option( self::SECRET_OPTION, $hex, '', 'no' );
		}
		self::$key = ctype_xdigit( $hex ) ? hex2bin( $hex ) : '';
		return self::$key;
	}

	/**
	 * Same tag as Hasher.fingerprint() in Python, to check both share the secret.
	 *
	 * @return string
	 */
	public static function secret_id() {
		$key = self::key();
		return '' === $key ? '' : substr( hash( 'sha256', "agentwall-guard-secret\0" . $key ), 0, 12 );
	}

	/**
	 * Lower-case, trimmed form of a value.
	 *
	 * @param string $value Value.
	 * @return string
	 */
	public static function normalise( $value ) {
		$v = trim( (string) $value );
		return function_exists( 'mb_strtolower' ) ? mb_strtolower( $v, 'UTF-8' ) : strtolower( $v );
	}

	/**
	 * One mailbox for every +tag and, at Gmail, every dotted spelling.
	 *
	 * @param string $email Address.
	 * @return string
	 */
	public static function canonical_mailbox( $email ) {
		$v  = self::normalise( $email );
		$at = strrpos( $v, '@' );
		if ( false === $at ) {
			return $v;
		}
		$local  = substr( $v, 0, $at );
		$domain = substr( $v, $at + 1 );
		$plus   = strpos( $local, '+' );
		if ( false !== $plus ) {
			$local = substr( $local, 0, $plus );
		}
		if ( in_array( $domain, array( 'gmail.com', 'googlemail.com' ), true ) ) {
			$local  = str_replace( '.', '', $local );
			$domain = 'gmail.com';
		}
		return $local . '@' . $domain;
	}

	/**
	 * The pseudonym of a value for one purpose.
	 *
	 * @param string $purpose account, domain, mailbox, session, device, coupon, network, pm or order.
	 * @param string $value   Value in clear.
	 * @return string 24 hex characters, or '' for an empty value or no secret.
	 */
	public static function h( $purpose, $value ) {
		$v   = self::normalise( $value );
		$key = self::key();
		if ( '' === $v || '' === $key ) {
			return '';
		}
		if ( 'mailbox' === $purpose ) {
			$v = self::canonical_mailbox( $v );
		}
		return substr( hash_hmac( 'sha256', $purpose . "\0" . $v, $key ), 0, self::HASH_HEX );
	}

	/**
	 * The domain part of an email address.
	 *
	 * @param string $email Address.
	 * @return string
	 */
	public static function domain_of( $email ) {
		$v  = self::normalise( $email );
		$at = strrpos( $v, '@' );
		return false === $at ? '' : substr( $v, $at + 1 );
	}

	/**
	 * Whether an email domain is on the disposable list.
	 *
	 * @param string $domain Domain.
	 * @return bool
	 */
	public static function is_disposable( $domain ) {
		/**
		 * Filters the list of disposable email domains.
		 *
		 * @param string[] $domains Lower-case domains.
		 */
		$list = (array) apply_filters( 'agentwall_guard_disposable_domains', self::DISPOSABLE );
		return in_array( self::normalise( $domain ), $list, true );
	}

	/**
	 * "SUMMER2026" becomes "AAAAAA9999": the form of a code without the code.
	 *
	 * @param string $code Code.
	 * @return string
	 */
	public static function code_shape( $code ) {
		$code = strtoupper( substr( trim( (string) $code ), 0, 32 ) );
		$out  = '';
		$len  = strlen( $code );
		for ( $i = 0; $i < $len; $i++ ) {
			$ch = $code[ $i ];
			if ( ctype_digit( $ch ) ) {
				$out .= '9';
			} elseif ( ctype_alpha( $ch ) ) {
				$out .= 'A';
			} elseif ( '-' === $ch || '_' === $ch ) {
				$out .= $ch;
			} else {
				$out .= 'x';
			}
		}
		return $out;
	}

	/**
	 * A device pseudonym from the User-Agent of the request.
	 *
	 * @return string
	 */
	public static function device() {
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- only hashed, never stored or printed.
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) : '';
		return self::h( 'device', substr( $ua, 0, 512 ) );
	}

	/**
	 * ISO 8601 UTC time with milliseconds.
	 *
	 * @return string
	 */
	public static function now_iso() {
		$t = microtime( true );
		return gmdate( 'Y-m-d\TH:i:s', (int) $t ) . sprintf( '.%03dZ', (int) ( ( $t - floor( $t ) ) * 1000 ) );
	}

	/**
	 * Path of the event file, '' when off.
	 *
	 * @return string
	 */
	public static function path() {
		$s = AWG_Settings::get();
		/**
		 * Filters the path of the event file.
		 *
		 * @param string $path Absolute path, '' to write nothing.
		 */
		return (string) apply_filters( 'agentwall_guard_events_file', $s['events_file'] );
	}

	/**
	 * Append one event.
	 *
	 * @param string $type   Event type (login-failed, checkout ...).
	 * @param array  $fields Extra fields; null and '' values are left out.
	 * @return bool Whether it was written.
	 */
	public static function write( $type, array $fields = array() ) {
		$path = self::path();
		if ( '' === $path ) {
			return false;
		}
		$ev = array(
			'ts'     => self::now_iso(),
			'source' => 'wp-guard',
			'type'   => $type,
			'client' => AWG_Ip::client(),
			'signal' => 'input',
			'score'  => 0,
		);
		foreach ( $fields as $k => $v ) {
			if ( null === $v || '' === $v || array() === $v ) {
				continue;
			}
			$ev[ $k ] = $v;
		}
		$ev['evidence'] = new stdClass();
		$line           = wp_json_encode( $ev, JSON_UNESCAPED_SLASHES ) . "\n";
		$s              = AWG_Settings::get();
		clearstatcache( true, $path );
		if ( file_exists( $path ) && filesize( $path ) >= (int) $s['max_bytes'] ) {
			@rename( $path, $path . '.1' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename, WordPress.PHP.NoSilencedErrors.Discouraged -- rotation of the plugin's own log; another request may have rotated it first.
		}
		$dir = dirname( $path );
		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
		}
		$ok = false !== @file_put_contents( $path, $line, FILE_APPEND | LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, WordPress.PHP.NoSilencedErrors.Discouraged -- append under a lock, which WP_Filesystem cannot do; a failure is reported below, once.
		if ( ! $ok ) {
			static $warned = false;
			if ( ! $warned ) {
				$warned = true;
				// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- operators need to see this.
				error_log( 'agentwall-guard: cannot write the event file ' . $path );
			}
		}
		return $ok;
	}
}
