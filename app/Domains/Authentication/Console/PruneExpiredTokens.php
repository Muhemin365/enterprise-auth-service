<?php

declare(strict_types=1);

namespace Domain\Authentication\Console;

use Domain\Authentication\Models\RefreshToken;
use Illuminate\Console\Command;
use Illuminate\Support\Carbon;

class PruneExpiredTokens extends Command
{
    protected $signature = 'auth:prune-tokens
        {--hours=24 : Prune tokens expired more than this many hours ago}
        {--dry-run : Perform a dry run without deleting}';

    protected $description = 'Prune expired and revoked refresh tokens from the database';

    public function handle(): int
    {
        $hours = (int) $this->option('hours');
        $cutoff = Carbon::now()->subHours($hours);
        $dryRun = (bool) $this->option('dry-run');

        $query = RefreshToken::where(function ($q) use ($cutoff) {
            $q->where('expires_at', '<', $cutoff)
              ->orWhere('revoked_at', '<', $cutoff);
        });

        $count = $query->count();

        if ($count === 0) {
            $this->info('No expired tokens to prune.');

            return Command::SUCCESS;
        }

        if ($dryRun) {
            $this->info("[DRY RUN] Would prune {$count} expired/revoked tokens.");

            return Command::SUCCESS;
        }

        $query->delete();

        $this->info("Pruned {$count} expired/revoked tokens.");

        return Command::SUCCESS;
    }
}
