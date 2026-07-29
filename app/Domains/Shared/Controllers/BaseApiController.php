<?php

declare(strict_types=1);

namespace Domain\Shared\Controllers;

use Illuminate\Routing\Controller;
use Domain\Shared\Traits\ApiResponse;

abstract class BaseApiController extends Controller
{
    use ApiResponse;
}
