<?php

use Illuminate\Support\Facades\Schedule;

Schedule::command('auth:prune-tokens --hours=24')->daily();
