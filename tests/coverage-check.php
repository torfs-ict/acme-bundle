<?php

declare(strict_types=1);

/*
 * Fails unless the clover report shows every executable line covered, and
 * lists the uncovered lines per file when it doesn't.
 *
 *   php tests/coverage-check.php var/coverage/clover.xml
 */

$file = $argv[1] ?? 'var/coverage/clover.xml';
$clover = is_file($file) ? simplexml_load_file($file) : false;
if (false === $clover) {
    fwrite(\STDERR, "No clover report at {$file}; run `composer test-coverage` first.\n");
    exit(1);
}

$root = getcwd().'/';
$total = 0;
$uncovered = [];
foreach ($clover->xpath('//file') ?: [] as $source) {
    $missed = [];
    foreach ($source->line as $line) {
        if ('stmt' !== (string) $line['type']) {
            continue;
        }
        ++$total;
        if (0 === (int) $line['count']) {
            $missed[] = (int) $line['num'];
        }
    }
    if ([] !== $missed) {
        $uncovered[str_replace($root, '', (string) $source['name'])] = $missed;
    }
}

$missedCount = array_sum(array_map(count(...), $uncovered));
printf("Line coverage: %.2f%% (%d/%d)\n", $total > 0 ? 100 * ($total - $missedCount) / $total : 100, $total - $missedCount, $total);
if ([] === $uncovered) {
    exit(0);
}

foreach ($uncovered as $path => $lines) {
    printf("  %s: %s\n", $path, implode(', ', $lines));
}
exit(1);
