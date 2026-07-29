<?php

declare(strict_types=1);

namespace Domain\Shared\Enums;

enum RoleEnum: string
{
    case SUPER_ADMIN = 'super-admin';
    case ADMIN = 'admin';
    case MANAGER = 'manager';
    case EMPLOYEE = 'employee';
    case CUSTOMER = 'customer';
    case DEVELOPER = 'developer';

    public function label(): string
    {
        return match ($this) {
            self::SUPER_ADMIN => 'Super Admin',
            self::ADMIN => 'Admin',
            self::MANAGER => 'Manager',
            self::EMPLOYEE => 'Employee',
            self::CUSTOMER => 'Customer',
            self::DEVELOPER => 'Developer',
        };
    }
}
