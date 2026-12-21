=== agentwall guard ===
Contributors: erothan11
Tags: security, login, woocommerce, card testing, credential stuffing
Requires at least: 6.0
Tested up to: 6.9
Requires PHP: 7.4
Stable tag: 0.1.0
License: GPL-3.0-or-later
License URI: https://www.gnu.org/licenses/gpl-3.0.html

Copyright (c) 2026 Fran Rudes (@Erothan-11)
SPDX-License-Identifier: GPL-3.0-or-later

Bridge between WordPress/WooCommerce and agentwall guard: records sensitive actions with hashed identifiers and applies delay, challenge, second factor or block.

== Description ==

The plugin records logins, second-factor attempts, XML-RPC logins, signups, password resets, account changes, checkouts with their payment outcome, saved payment methods and coupon attempts. It writes them as JSON lines for `agentwall guard`, which scores credential stuffing, password spraying, card testing, coupon guessing, fake signups, reset floods and account takeover.

It reads the decision file that `agentwall guard` writes and applies the strictest matching entry for the client address, its network, the account, the session or the mail domain. Its own counters (login failures, declined payments and invalid coupons per address) work without the scorer.

* Log-only by default: in that mode it only records what it would have done.
* No clear identifiers: usernames, emails, sessions, devices, coupon codes and payment tokens are written as keyed HMACs (shared secret with the scorer). Card data is never read.
* Never a block on an account: the strongest action for an account is a second factor (a 2FA plugin if installed, or an emailed code when turned on).
* Staff (edit_posts, manage_woocommerce or edit_shop_orders) are recorded as staff, so tills and POS logins are not scored as attacks.
* Generic messages that do not say whether an account exists.
* WP-CLI: `wp agentwall-guard status`, `wp agentwall-guard unblock <ip> [--minutes=<n>]`.

Full documentation: docs/guard.md in the agentwall repository.

== Installation ==

1. Copy the `agentwall-guard` folder to `wp-content/plugins/` and activate it.
2. Run `agentwall guard init` on the server and set Settings > agentwall guard > Secret file to the file it prints, or define `AGENTWALL_GUARD_SECRET_FILE` in wp-config.php. Keep it outside the web root.
3. Set the event file and the decision file, and the trusted proxies if the site is behind a reverse proxy or CDN.
4. Leave the mode on log-only for a week, read the `decision` events, then switch to enforce here and in guard.ini.

== Frequently Asked Questions ==

= Does it send data anywhere? =

No. It writes local files and reads one local file. Email codes are sent with wp_mail only when the email second factor is turned on.

= What does uninstall remove? =

The settings, the unblock overrides, the plugin's own secret option, the scheduled cleanup and the transients it created. Event and decision files are left in place.

== Changelog ==

= 0.1.0 =
* First version.
