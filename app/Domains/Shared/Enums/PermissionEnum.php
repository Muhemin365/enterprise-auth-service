<?php

declare(strict_types=1);

namespace Domain\Shared\Enums;

enum PermissionEnum: string
{
    case USERS_CREATE = 'users.create';
    case USERS_VIEW = 'users.view';
    case USERS_UPDATE = 'users.update';
    case USERS_DELETE = 'users.delete';
    case ROLES_MANAGE = 'roles.manage';
    case AUDIT_VIEW = 'audit.view';
    case API_KEYS_MANAGE = 'api_keys.manage';
    case SESSIONS_VIEW = 'sessions.view';
    case SESSIONS_REVOKE = 'sessions.revoke';
    case SETTINGS_MANAGE = 'settings.manage';

    public function label(): string
    {
        return match ($this) {
            self::USERS_CREATE => 'Create Users',
            self::USERS_VIEW => 'View Users',
            self::USERS_UPDATE => 'Update Users',
            self::USERS_DELETE => 'Delete Users',
            self::ROLES_MANAGE => 'Manage Roles',
            self::AUDIT_VIEW => 'View Audit Logs',
            self::API_KEYS_MANAGE => 'Manage API Keys',
            self::SESSIONS_VIEW => 'View Sessions',
            self::SESSIONS_REVOKE => 'Revoke Sessions',
            self::SETTINGS_MANAGE => 'Manage Settings',
        };
    }
}
