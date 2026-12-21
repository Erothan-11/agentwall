<?php
/**
 * Decisions: the file written by 'agentwall guard', local counters, overrides.
 *
 * The decision file (schema agentwall-guard-decisions/1) holds, per address,
 * network, account, session and email domain, an action, the areas it
 * applies to and an end time. It is read at most once per request and only
 * when a sensitive action happens (a login, a checkout ...), never on page
 * views. Local counters in transients cover the gap between two runs of the
 * scorer: failed logins per address, declined payments per session and
 * address, coupon tries per address. 'wp agentwall-guard unblock IP' writes
 * an override that wins over both for unblock_minutes.
 *
 * @package Agentwall_Guard
 */

/*
 * Copyright (c) 2026 Fran Rudes (@Erothan-11)
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

defined( 'ABSPATH' ) || exit;

/**
 * Decision lookups.
 */
final class AWG_Decisions {

	const SCHEMA    = 'agentwall-guard-decisions/1';
	const OVERRIDES = 'agentwall_guard_overrides';
	const RANK      = array(
		''              => 0,
		'delay'         => 1,
		'challenge'     => 2,
		'second-factor' => 3,
		'block'         => 4,
	);
	const WINDOWS   = array(
		'f' => 900,
		'd' => 3600,
		'c' => 900,
	);

	/**
	 * Parsed decision file for this request.
	 *
	 * @var array|null
	 */
	private static $data = null;

	/**
	 * Path of the decision file, '' when off.
	 *
	 * @return string
	 */
	public static function path() {
		$s = AWG_Settings::get();
		/**
		 * Filters the path of the decision file.
		 *
		 * @param string $path Absolute path, '' for none.
		 */
		return (string) apply_filters( 'agentwall_guard_decisions_file', $s['decisions_file'] );
	}

	/**
	 * The decision file, parsed, or an empty structure.
	 *
	 * @return array
	 */
	public static function data() {
		if ( null !== self::$data ) {
			return self::$data;
		}
		self::$data = array();
		$path       = self::path();
		if ( '' === $path || ! is_readable( $path ) ) {
			return self::$data;
		}
		$mtime = (int) filemtime( $path );
		$cache = wp_cache_get( 'decisions', 'agentwall-guard' );
		if ( is_array( $cache ) && isset( $cache['mtime'], $cache['data'] ) && $cache['mtime'] === $mtime && $cache['path'] === $path ) {
			self::$data = $cache['data'];
			return self::$data;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a local file written by agentwall.
		$raw  = (string) file_get_contents( $path, false, null, 0, 16 * 1024 * 1024 );
		$data = json_decode( $raw, true );
		if ( is_array( $data ) && isset( $data['schema'] ) && self::SCHEMA === $data['schema'] ) {
			self::$data = $data;
		}
		wp_cache_set(
			'decisions',
			array(
				'mtime' => $mtime,
				'path'  => $path,
				'data'  => self::$data,
			),
			'agentwall-guard',
			60
		);
		return self::$data;
	}

	/**
	 * Forget the cached file (tests, CLI).
	 */
	public static function reset() {
		self::$data = null;
		wp_cache_delete( 'decisions', 'agentwall-guard' );
	}

	/**
	 * The active entry of one table for one key, or null.
	 *
	 * @param string $table ips, networks, accounts, sessions or domains.
	 * @param string $key   Address, network or hash.
	 * @param string $area  login, checkout, payment-method, coupon, signup or reset.
	 * @return array|null
	 */
	public static function entry( $table, $key, $area ) {
		if ( '' === $key ) {
			return null;
		}
		$d = self::data();
		if ( empty( $d[ $table ][ $key ] ) || ! is_array( $d[ $table ][ $key ] ) ) {
			return null;
		}
		$e = $d[ $table ][ $key ];
		if ( empty( $e['until'] ) || (int) $e['until'] <= time() ) {
			return null;
		}
		$areas = isset( $e['areas'] ) ? (array) $e['areas'] : array();
		if ( ! empty( $areas ) && ! in_array( $area, $areas, true ) ) {
			return null;
		}
		$action = isset( $e['action'] ) ? (string) $e['action'] : '';
		if ( ! isset( self::RANK[ $action ] ) ) {
			return null;
		}
		if ( 'accounts' === $table && 'block' === $action ) {
			$action = 'second-factor';  // An account alone is never blocked.
		}
		return array(
			'action' => $action,
			'why'    => $table . ' ' . ( isset( $e['kind'] ) ? $e['kind'] : '' ) . ' ' . ( isset( $e['score'] ) ? (int) $e['score'] : 0 ),
		);
	}

	/**
	 * Key of a local counter.
	 *
	 * @param string $kind f (login failures), d (declines), c (coupon tries).
	 * @param string $who  Address or session hash.
	 * @return string
	 */
	private static function counter_key( $kind, $who ) {
		return 'awg_' . $kind . '_' . substr( md5( $who ), 0, 20 );
	}

	/**
	 * Add one to a local counter; returns the new value.
	 *
	 * @param string $kind Counter kind.
	 * @param string $who  Address or session hash.
	 * @return int
	 */
	public static function bump( $kind, $who ) {
		if ( '' === $who ) {
			return 0;
		}
		$k = self::counter_key( $kind, $who );
		$n = (int) get_transient( $k ) + 1;
		set_transient( $k, $n, self::WINDOWS[ $kind ] );
		return $n;
	}

	/**
	 * Current value of a local counter.
	 *
	 * @param string $kind Counter kind.
	 * @param string $who  Address or session hash.
	 * @return int
	 */
	public static function count( $kind, $who ) {
		return '' === $who ? 0 : (int) get_transient( self::counter_key( $kind, $who ) );
	}

	/**
	 * Clear every local counter of an address.
	 *
	 * @param string $ip Address.
	 */
	public static function clear_counters( $ip ) {
		foreach ( array_keys( self::WINDOWS ) as $kind ) {
			delete_transient( self::counter_key( $kind, $ip ) );
		}
	}

	/**
	 * Active overrides: address => until.
	 *
	 * @return array<string,int>
	 */
	public static function overrides() {
		$o = get_option( self::OVERRIDES, array() );
		return is_array( $o ) ? $o : array();
	}

	/**
	 * Whether an address was unblocked by hand and is still left alone.
	 *
	 * @param string $ip Address.
	 * @return bool
	 */
	public static function overridden( $ip ) {
		$o = self::overrides();
		return '' !== $ip && isset( $o[ $ip ] ) && (int) $o[ $ip ] > time();
	}

	/**
	 * Leave an address alone for some minutes and clear its counters.
	 *
	 * @param string $ip      Address.
	 * @param int    $minutes Minutes.
	 * @return bool
	 */
	public static function unblock( $ip, $minutes ) {
		$ip = AWG_Ip::normalize( $ip );
		if ( '' === $ip ) {
			return false;
		}
		$o        = self::overrides();
		$o[ $ip ] = time() + max( 1, (int) $minutes ) * MINUTE_IN_SECONDS;
		update_option( self::OVERRIDES, $o, false );
		self::clear_counters( $ip );
		return true;
	}

	/**
	 * Drop expired overrides.
	 */
	public static function prune_overrides() {
		$now = time();
		$o   = array_filter(
			self::overrides(),
			function ( $until ) use ( $now ) {
				return (int) $until > $now;
			}
		);
		update_option( self::OVERRIDES, $o, false );
	}

	/**
	 * The strictest action for this request in one area.
	 *
	 * @param string $area    Area.
	 * @param string $ip      Address.
	 * @param string $account Account hash, '' when unknown.
	 * @param string $session Session hash, '' when unknown.
	 * @param string $domain  Email domain hash (signups), '' otherwise.
	 * @return array{action:string,why:string}
	 */
	public static function verdict( $area, $ip, $account = '', $session = '', $domain = '' ) {
		$best = array(
			'action' => '',
			'why'    => '',
		);
		if ( self::overridden( $ip ) ) {
			return $best;
		}
		$candidates = array(
			self::entry( 'ips', $ip, $area ),
			self::entry( 'networks', AWG_Ip::network( $ip ), $area ),
			self::entry( 'accounts', $account, $area ),
			self::entry( 'sessions', $session, $area ),
			self::entry( 'domains', $domain, $area ),
		);
		$s          = AWG_Settings::get();
		if ( 'login' === $area && (int) $s['fail_limit'] > 0 && self::count( 'f', $ip ) >= (int) $s['fail_limit'] ) {
			$candidates[] = array(
				'action' => 'challenge',
				'why'    => 'local: ' . self::count( 'f', $ip ) . ' failed logins in 15 min',
			);
		}
		if ( in_array( $area, array( 'checkout', 'payment-method' ), true ) && (int) $s['decline_limit'] > 0 ) {
			$n = max( self::count( 'd', $ip ), self::count( 'd', $session ) );
			if ( $n >= (int) $s['decline_limit'] ) {
				$candidates[] = array(
					'action' => 'block',
					'why'    => 'local: ' . $n . ' declined payments in 1 h',
				);
			}
		}
		if ( 'coupon' === $area && (int) $s['coupon_limit'] > 0 && self::count( 'c', $ip ) >= (int) $s['coupon_limit'] ) {
			$candidates[] = array(
				'action' => 'block',
				'why'    => 'local: ' . self::count( 'c', $ip ) . ' coupon tries in 15 min',
			);
		}
		foreach ( $candidates as $c ) {
			if ( is_array( $c ) && self::RANK[ $c['action'] ] > self::RANK[ $best['action'] ] ) {
				$best = $c;
			}
		}
		return $best;
	}
}
