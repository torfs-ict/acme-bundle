<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Support;

/**
 * A private temp directory per test, so paratest workers never share state files.
 */
trait TempDir
{
    private string $tempDir;

    protected function createTempDir(): string
    {
        $this->tempDir = sys_get_temp_dir().'/acme-test-'.bin2hex(random_bytes(6));
        mkdir($this->tempDir, 0o700, true);

        return $this->tempDir;
    }

    protected function removeTempDir(): void
    {
        $files = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->tempDir, \FilesystemIterator::SKIP_DOTS), \RecursiveIteratorIterator::CHILD_FIRST);
        foreach ($files as $file) {
            \assert($file instanceof \SplFileInfo);
            $file->isDir() ? rmdir($file->getPathname()) : unlink($file->getPathname());
        }
        rmdir($this->tempDir);
    }
}
