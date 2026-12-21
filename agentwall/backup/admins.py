# Copyright (c) 2026 Fran Rudes (@Erothan-11)
# SPDX-License-Identifier: GPL-3.0-or-later
"""Administrators and WordPress cron events found in SQL dumps.

The tables are recognised by name (signatures/backup.ini [tables], any
prefix) and by the columns below, so a table that only shares the name is
ignored. Only the columns in 'keep' are read: password hashes, sessions and
tokens are never decoded, kept or printed.

  WordPress    {p}users + {p}usermeta '{p}[N_]capabilities' with 'administrator';
               multisite super admins in {p}sitemeta 'site_admins'
  Drupal       uid 1, and users with a role in drupal_roles (user__roles in 8+,
               users_roles + role in 7)
  Joomla       {p}user_usergroup_map group in joomla_groups (8, Super Users)
  Magento      every {p}admin_user row
  PrestaShop   every {p}employee row (profile 1 is SuperAdmin)
  Moodle       {p}config 'siteadmins' + {p}user
  Nextcloud    {p}group_user in nextcloud_groups (admin) + {p}users, email from {p}preferences
"""

import time
from datetime import datetime, timezone

from . import phpser

SPECS = {
    # kind: (needed columns, kept columns, columns for dumps without CREATE TABLE)
    "wp-users": (("id", "user_login"), ("id", "user_login", "user_email", "user_registered"),
                 ("id", "user_login", "user_pass", "user_nicename", "user_email", "user_url", "user_registered",
                  "user_activation_key", "user_status", "display_name")),
    "wp-usermeta": (("user_id", "meta_key", "meta_value"), ("user_id", "meta_key", "meta_value"),
                    ("umeta_id", "user_id", "meta_key", "meta_value")),
    "wp-options": (("option_name", "option_value"), ("option_name", "option_value"),
                   ("option_id", "option_name", "option_value", "autoload")),
    "wp-sitemeta": (("meta_key", "meta_value", "site_id"), ("meta_key", "meta_value"),
                    ("meta_id", "site_id", "meta_key", "meta_value")),
    "drupal-users": (("uid", "name", "mail"), ("uid", "name", "mail", "created", "status"), None),
    "drupal-user-roles": (("entity_id", "roles_target_id"), ("entity_id", "roles_target_id"), None),
    "drupal-users-roles": (("uid", "rid"), ("uid", "rid"), None),
    "drupal-role": (("rid", "name"), ("rid", "name"), None),
    "joomla-users": (("id", "username", "email", "registerdate"), ("id", "username", "email", "registerdate", "block"),
                     None),
    "joomla-usergroup-map": (("user_id", "group_id"), ("user_id", "group_id"), None),
    "magento-admin-user": (("user_id", "username", "email"), ("user_id", "username", "email", "created", "is_active"),
                           None),
    "prestashop-employee": (("id_employee", "email", "id_profile"), ("id_employee", "email", "id_profile", "active",
                                                                     "date_add"), None),
    "moodle-user": (("id", "username", "email", "timecreated"), ("id", "username", "email", "timecreated", "deleted"),
                    None),
    "moodle-config": (("name", "value"), ("name", "value"), None),
    "nextcloud-users": (("uid", "displayname"), ("uid",), None),
    "nextcloud-group-user": (("gid", "uid"), ("gid", "uid"), None),
    "nextcloud-preferences": (("userid", "appid", "configkey", "configvalue"), ("userid", "configvalue"), None),
}

FILTERS = {
    "wp-usermeta": lambda r: str(r.get("meta_key") or "").endswith("capabilities"),
    "wp-options": lambda r: r.get("option_name") == "cron",
    "wp-sitemeta": lambda r: r.get("meta_key") == "site_admins",
    "moodle-config": lambda r: r.get("name") == "siteadmins",
    "nextcloud-preferences": lambda r: r.get("appid") == "settings" and r.get("configkey") == "email",
}


def make_want(rules):
    """The want() callback of sqldump.read_dump for the tables in rules.tables."""
    def want(table, cols):
        plans = []
        colset = set(cols or ())
        for kind, rx in rules.tables:
            spec = SPECS.get(kind)
            if spec is None:
                continue
            m = rx.match(table)
            if not m:
                continue
            need, keep, fallback = spec
            use = None
            if cols:
                if not all(c in colset for c in need):
                    continue
            elif fallback:
                use = list(fallback)
            else:
                continue
            prefix = m.groupdict().get("prefix") or ""
            plans.append((kind, prefix, keep, FILTERS.get(kind), use))
        return plans
    return want


def parse_time(v):
    """Epoch seconds from a unix time or 'YYYY-MM-DD HH:MM:SS' (UTC), else None."""
    if v is None:
        return None
    s = str(v).strip()
    if not s or s.startswith("0000"):
        return None
    if s.isdigit():
        n = int(s)
        return n if n > 0 else None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(s[:19], fmt).replace(tzinfo=timezone.utc).timestamp()
        except ValueError:
            continue
    return None


class Admin:
    __slots__ = ("platform", "site", "uid", "login", "email", "created", "role", "active")

    def __init__(self, platform, site, uid, login, email, created, role, active=True):
        self.platform = platform
        self.site = site
        self.uid = str(uid) if uid is not None else ""
        self.login = str(login or "")
        self.email = str(email or "")
        self.created = created
        self.role = role
        self.active = active

    @property
    def domain(self):
        e = self.email.strip().lower()
        return e.rpartition("@")[2] if "@" in e else ""

    def key_text(self):
        return "%s:%s:%s" % (self.platform, self.site, self.login.strip().lower() or self.uid)


def _by(rows, kind, col):
    out = {}
    for _table, prefix, r in rows.get(kind, ()):
        out.setdefault(prefix, {})[str(r.get(col))] = r
    return out


def find(dump, cfg, problems, site_tag=""):
    """[Admin] from a sqldump.Dump."""
    rows = dump.rows
    out = []

    def site(prefix):
        return "%s%s" % (site_tag + "/" if site_tag else "", prefix or "-")

    # WordPress
    users = _by(rows, "wp-users", "id")
    for _t, prefix, r in rows.get("wp-usermeta", ()):
        key = str(r.get("meta_key") or "")
        if not key.startswith(prefix) or not key.endswith("capabilities"):
            continue
        middle = key[len(prefix):-len("capabilities")]
        if middle and not (middle.endswith("_") and middle[:-1].isdigit()):
            continue
        try:
            caps, info = phpser.loads(r.get("meta_value") or "")
        except phpser.PHPSerializeError as e:
            problems.append("%s: capabilities of user %s unreadable (%s)" % (site(prefix), r.get("user_id"), e))
            continue
        if not isinstance(caps, dict) or not caps.get("administrator"):
            continue
        u = users.get(prefix, {}).get(str(r.get("user_id")))
        if u is None:
            problems.append("%s: administrator capability for user id %s, who is not in %susers" % (
                site(prefix), r.get("user_id"), prefix))
            out.append(Admin("wordpress", site(prefix), r.get("user_id"), "", "", None,
                             "administrator (no user row)"))
            continue
        role = "administrator" + (" (blog %s)" % middle[:-1] if middle else "")
        out.append(Admin("wordpress", site(prefix), u.get("id"), u.get("user_login"), u.get("user_email"),
                         parse_time(u.get("user_registered")), role))
    for _t, prefix, r in rows.get("wp-sitemeta", ()):
        try:
            logins, _info = phpser.loads(r.get("meta_value") or "")
        except phpser.PHPSerializeError as e:
            problems.append("%s: site_admins unreadable (%s)" % (site(prefix), e))
            continue
        if not isinstance(logins, dict):
            continue
        by_login = {str(u.get("user_login")).lower(): u for u in users.get(prefix, {}).values()}
        for login in logins.values():
            u = by_login.get(str(login).lower(), {})
            out.append(Admin("wordpress", site(prefix), u.get("id"), login, u.get("user_email"),
                             parse_time(u.get("user_registered")), "super-admin"))

    # Drupal
    dusers = _by(rows, "drupal-users", "uid")
    roles = {}
    for _t, prefix, r in rows.get("drupal-role", ()):
        roles.setdefault(prefix, {})[str(r.get("rid"))] = str(r.get("name") or "")
    admin_uids = {}
    for _t, prefix, r in rows.get("drupal-user-roles", ()):
        if str(r.get("roles_target_id")) in cfg.drupal_roles:
            admin_uids.setdefault(prefix, {})[str(r.get("entity_id"))] = str(r.get("roles_target_id"))
    for _t, prefix, r in rows.get("drupal-users-roles", ()):
        name = roles.get(prefix, {}).get(str(r.get("rid")), str(r.get("rid")))
        if name in cfg.drupal_roles:
            admin_uids.setdefault(prefix, {})[str(r.get("uid"))] = name
    for prefix, us in dusers.items():
        for uid, u in us.items():
            role = admin_uids.get(prefix, {}).get(uid)
            if uid == "1":
                role = "uid 1 (superuser)" + (", " + role if role else "")
            if role:
                out.append(Admin("drupal", site(prefix), uid, u.get("name"), u.get("mail"),
                                 parse_time(u.get("created")), role, str(u.get("status", "1")) != "0"))

    # Joomla
    jusers = _by(rows, "joomla-users", "id")
    for _t, prefix, r in rows.get("joomla-usergroup-map", ()):
        if str(r.get("group_id")) not in cfg.joomla_groups:
            continue
        u = jusers.get(prefix, {}).get(str(r.get("user_id")))
        if u is None:
            continue
        out.append(Admin("joomla", site(prefix), u.get("id"), u.get("username"), u.get("email"),
                         parse_time(u.get("registerdate")), "group %s" % r.get("group_id"),
                         str(u.get("block", "0")) == "0"))

    # Magento
    for _t, prefix, r in rows.get("magento-admin-user", ()):
        out.append(Admin("magento", site(prefix), r.get("user_id"), r.get("username"), r.get("email"),
                         parse_time(r.get("created")), "admin_user", str(r.get("is_active", "1")) != "0"))

    # PrestaShop
    for _t, prefix, r in rows.get("prestashop-employee", ()):
        role = "SuperAdmin" if str(r.get("id_profile")) == "1" else "employee (profile %s)" % r.get("id_profile")
        out.append(Admin("prestashop", site(prefix), r.get("id_employee"), r.get("email"), r.get("email"),
                         parse_time(r.get("date_add")), role, str(r.get("active", "1")) != "0"))

    # Moodle
    musers = _by(rows, "moodle-user", "id")
    for _t, prefix, r in rows.get("moodle-config", ()):
        for uid in str(r.get("value") or "").split(","):
            uid = uid.strip()
            if not uid:
                continue
            u = musers.get(prefix, {}).get(uid, {})
            out.append(Admin("moodle", site(prefix), uid, u.get("username"), u.get("email"),
                             parse_time(u.get("timecreated")), "site admin", str(u.get("deleted", "0")) == "0"))

    # Nextcloud
    nusers = _by(rows, "nextcloud-users", "uid")
    mails = {}
    for _t, prefix, r in rows.get("nextcloud-preferences", ()):
        mails.setdefault(prefix, {})[str(r.get("userid"))] = r.get("configvalue")
    for _t, prefix, r in rows.get("nextcloud-group-user", ()):
        if str(r.get("gid")) not in cfg.nextcloud_groups:
            continue
        uid = str(r.get("uid"))
        if nusers and uid not in nusers.get(prefix, {}):
            problems.append("%s: %s in group %s has no row in %susers" % (site(prefix), "a user", r.get("gid"), prefix))
        out.append(Admin("nextcloud", site(prefix), uid, uid, mails.get(prefix, {}).get(uid), None,
                         "group %s" % r.get("gid")))

    seen = set()
    unique = []
    for a in out:
        k = (a.key_text(), a.role)
        if k not in seen:
            seen.add(k)
            unique.append(a)
    return unique


class CronEvent:
    __slots__ = ("site", "hook", "schedule", "next_run", "args", "args_text", "objects", "interval")

    def __init__(self, site, hook, schedule, next_run, args, args_text, objects, interval):
        self.site = site
        self.hook = hook
        self.schedule = schedule
        self.next_run = next_run
        self.args = args
        self.args_text = args_text
        self.objects = objects
        self.interval = interval


def wp_cron(dump, problems, site_tag="", max_events=20000):
    """[CronEvent] from the 'cron' option of each WordPress options table."""
    out = []
    for _t, prefix, r in dump.rows.get("wp-options", ()):
        site = "%s%s" % (site_tag + "/" if site_tag else "", prefix or "-")
        try:
            value, info = phpser.loads(r.get("option_value") or "")
        except phpser.PHPSerializeError as e:
            problems.append("%s: the cron option cannot be read (%s)" % (site, e))
            continue
        if not isinstance(value, dict):
            continue
        for ts, hooks in value.items():
            if ts == "version" or not isinstance(hooks, dict):
                continue
            for hook, entries in hooks.items():
                if not isinstance(entries, dict):
                    continue
                for _sig, ev in entries.items():
                    if len(out) >= max_events:
                        problems.append("%s: more than %d cron events, the rest not read" % (site, max_events))
                        return out
                    ev = ev if isinstance(ev, dict) else {}
                    args = ev.get("args")
                    texts = list(phpser.walk_strings(args)) if args is not None else []
                    sched = ev.get("schedule")
                    out.append(CronEvent(site, str(hook), sched if sched else "single", _int(ts), args,
                                         " ".join(texts)[:4000], phpser.has_object(args) or phpser.has_object(ev),
                                         ev.get("interval")))
    return out


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def now():
    return time.time()
