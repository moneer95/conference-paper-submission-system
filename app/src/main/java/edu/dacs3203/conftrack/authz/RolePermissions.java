package edu.dacs3203.conftrack.authz;

import java.util.EnumSet;
import java.util.Map;
import java.util.Set;

/**
 * Deny by default: a permission is allowed only when a role lists it here. SR-04.
 * Adding a permission to a role is this map and nothing else.
 */
public final class RolePermissions {
    private static final Map<Role, Set<Permission>> GRANTS = Map.of(
            Role.AUTHOR, EnumSet.of(
                    Permission.SUBMIT_PAPER,
                    Permission.UPDATE_OWN_PAPER,
                    Permission.READ_OWN_PAPERS,
                    Permission.READ_OWN_LETTER,
                    Permission.CHANGE_PASSWORD,
                    Permission.LOGOUT),
            Role.REVIEWER, EnumSet.of(
                    Permission.LIST_ASSIGNED,
                    Permission.READ_ASSIGNED,
                    Permission.SUBMIT_REVIEW,
                    Permission.CHANGE_PASSWORD,
                    Permission.LOGOUT),
            Role.CHAIR, EnumSet.of(
                    Permission.LIST_ALL_PAPERS,
                    Permission.ASSIGN_REVIEWERS,
                    Permission.RECORD_DECISION,
                    Permission.READ_AUDIT,
                    Permission.VERIFY_AUDIT,
                    Permission.ENROLL_TOTP,
                    Permission.UNLOCK_ACCOUNT,
                    Permission.DISABLE_ACCOUNT,
                    Permission.CHANGE_PASSWORD,
                    Permission.LOGOUT));

    private static final Set<Permission> BEFORE_MFA = EnumSet.of(
            Permission.ENROLL_TOTP, Permission.CHANGE_PASSWORD, Permission.LOGOUT);

    private RolePermissions() {
    }

    public static boolean allows(Set<Role> roles, Permission permission) {
        for (Role role : roles) {
            if (GRANTS.getOrDefault(role, Set.of()).contains(permission)) {
                return true;
            }
        }
        return false;
    }

    public static boolean allowedBeforeMfa(Permission permission) {
        return BEFORE_MFA.contains(permission);
    }
}
