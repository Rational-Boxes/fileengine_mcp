# Copyright (C) 2026 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""LDAP authentication and role resolution — the auth/permission authority.

Mirrors the WebDAV/HTTP bridges' ``ldap_authenticator``: a real bind
authenticates the user, roles come from group membership, and a tenant's
``administrators`` group maps to the core's ``tenant_admin`` role (never
``system_admin``; S12). The resolved identity is forwarded to the gRPC core, which enforces ACLs."""
from dataclasses import dataclass, field
from typing import List, Optional

from ldap3 import Server, Connection, ALL, SUBTREE
from ldap3.utils.conv import escape_filter_chars
from ldap3.core.exceptions import LDAPException

from .failover import CircuitBreaker
from .tenant_access import is_service_principal, roles_in_tenant


@dataclass
class Identity:
    user: str
    roles: List[str] = field(default_factory=list)
    tenant: str = "default"
    authenticated: bool = False


class _ServerUnreachable(Exception):
    """The directory server couldn't be reached (vs. a credential rejection) —
    signals the caller to fail over to the replica."""


# Process-wide breaker for the master directory (REPLICATION_FAILOVER.md).
_ldap_breaker: Optional[CircuitBreaker] = None


def _breaker(cfg) -> CircuitBreaker:
    global _ldap_breaker
    if _ldap_breaker is None:
        _ldap_breaker = CircuitBreaker(cooldown_s=getattr(cfg, "failover_cooldown_s", 30))
    return _ldap_breaker


def _ldap_targets(cfg):
    """Ordered (uri, is_primary) directories to try. Master first while healthy;
    replica-only while the breaker says the master is down (re-probed after the
    cooldown). No replica configured -> just the master (unchanged behavior)."""
    if not getattr(cfg, "ldap_replica_enabled", False):
        return [(cfg.ldap_uri, True)]
    if _breaker(cfg).should_try_primary():
        return [(cfg.ldap_uri, True), (cfg.ldap_uri_replica, False)]
    return [(cfg.ldap_uri_replica, False)]


def authenticate(cfg, username: str, password: str) -> Identity:
    """Bind as ``username`` to authenticate, then resolve roles from LDAP groups.

    Returns an Identity with ``authenticated=False`` if the bind fails or the
    user is not found. When a replica directory is configured, an unreachable
    master fails over to the replica (auth is read-only). The tenant is from config."""
    ident = Identity(user=username, tenant=cfg.tenant)
    if not username or not password:
        return ident

    for uri, is_primary in _ldap_targets(cfg):
        try:
            result = _authenticate_against(uri, cfg, username, password)
            if is_primary:
                _breaker(cfg).reset()
            return result
        except _ServerUnreachable:
            if is_primary:
                _breaker(cfg).trip()
            continue  # fall over to the replica
    return ident


def resolve_roles(cfg, username: str, tenant: Optional[str] = None) -> Identity:
    """Resolve a user's roles WITHOUT a password bind (for key:secret auth, §16):
    a service-bind search by uid + group-membership roles. ``authenticated`` is True
    iff the uid exists. Mirrors :func:`authenticate`'s replica failover.

    ``tenant`` is the tenant the REQUEST is for, and the roles are the ones held
    there. It defaults to the configured tenant (the stdio transport, which is
    pinned). The HTTP transport must pass it: it serves whichever tenant the
    request names, and resolving in the configured tenant then stamping the
    request's tenant on the result handed a user their roles from ANOTHER tenant
    — an administrator of the configured tenant acted as one everywhere, and a
    member of only the requested tenant could not sign in at all."""
    tenant = tenant or cfg.tenant
    ident = Identity(user=username, tenant=tenant)
    if not username:
        return ident
    for uri, is_primary in _ldap_targets(cfg):
        try:
            result = _resolve_roles_against(uri, cfg, username, tenant)
            if is_primary:
                _breaker(cfg).reset()
            return result
        except _ServerUnreachable:
            if is_primary:
                _breaker(cfg).trip()
            continue
    return ident


def _resolve_roles_against(uri: str, cfg, username: str,
                           tenant: Optional[str] = None) -> Identity:
    """Service-bind role resolution against one directory (no user bind). Raises
    :class:`_ServerUnreachable` if the directory can't be reached."""
    ident = Identity(user=username, tenant=tenant or cfg.tenant)
    server = Server(uri, get_info=ALL)
    try:
        svc = Connection(server, cfg.ldap_bind_dn, cfg.ldap_bind_password, auto_bind=True)
    except LDAPException as e:
        raise _ServerUnreachable(uri) from e
    try:
        # Match uid OR mail: the platform hands services an EMAIL as their
        # identity (FILEENGINE_*_USER all come from fileengine_ldap_admin_email),
        # so a uid-only filter matches nothing and the caller sees a flat 401
        # indistinguishable from a wrong password.
        svc.search(cfg.ldap_user_base, f"(|(uid={escape_filter_chars(username)})(mail={escape_filter_chars(username)}))", search_scope=SUBTREE, attributes=["cn"])
        if not svc.entries:
            return ident
        user_dn = svc.entries[0].entry_dn
        # Roles held in THIS tenant. Searching the whole tenant base returned a
        # union across every tenant, so a user who was `administrators` anywhere
        # arrived here holding system_admin in the tenant this server is pinned
        # to. Empty means not a member.
        roles = roles_in_tenant(svc, cfg, user_dn, ident.tenant)
        if not roles and not is_service_principal(cfg, username):
            return ident          # authenticated=False: bound, but not a member

        ident.roles = roles
        ident.authenticated = True
        return ident
    finally:
        svc.unbind()


def _authenticate_against(uri: str, cfg, username: str, password: str) -> Identity:
    """Run the bind + role resolution against one directory. Raises
    :class:`_ServerUnreachable` if the directory can't be reached."""
    ident = Identity(user=username, tenant=cfg.tenant)
    server = Server(uri, get_info=ALL)
    try:
        # Service bind to look up the user's DN. A failure here is treated as the
        # server being unreachable (so the caller can fail over).
        svc = Connection(server, cfg.ldap_bind_dn, cfg.ldap_bind_password, auto_bind=True)
    except LDAPException as e:
        raise _ServerUnreachable(uri) from e

    try:
        svc.search(cfg.ldap_user_base, f"(|(uid={escape_filter_chars(username)})(mail={escape_filter_chars(username)}))", search_scope=SUBTREE, attributes=["cn"])
        if not svc.entries:
            return ident
        user_dn = svc.entries[0].entry_dn

        # Authentication: bind as the user with their password.
        try:
            user_conn = Connection(server, user_dn, password, auto_bind=True)
            user_conn.unbind()
        except LDAPException:
            return ident

        # Roles held in THIS tenant. Searching the whole tenant base returned a
        # union across every tenant, so a user who was `administrators` anywhere
        # arrived here holding system_admin in the tenant this server is pinned
        # to. Empty means not a member.
        roles = roles_in_tenant(svc, cfg, user_dn, ident.tenant)
        if not roles and not is_service_principal(cfg, username):
            return ident          # authenticated=False: bound, but not a member

        ident.roles = roles
        ident.authenticated = True
        return ident
    finally:
        svc.unbind()
