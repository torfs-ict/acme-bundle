<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Tests\Support;

/**
 * A local TLS endpoint (tls-server.php in a child process) serving a given
 * certificate on 127.0.0.1 at a random free port. The child exits when its
 * stdin closes, so it never outlives the test process.
 */
final class TlsServer
{
    /**
     * @param resource             $process
     * @param array<int, resource> $pipes
     */
    private function __construct(
        public readonly int $port,
        private $process,
        private array $pipes,
        private readonly string $dir,
    ) {
    }

    public static function start(string $certificatePem, string $keyPem): self
    {
        $dir = sys_get_temp_dir().'/acme-tls-'.bin2hex(random_bytes(6));
        mkdir($dir, 0o700);
        file_put_contents($dir.'/cert.pem', $certificatePem);
        file_put_contents($dir.'/key.pem', $keyPem);

        $process = proc_open(
            [\PHP_BINARY, __DIR__.'/tls-server.php', $dir.'/cert.pem', $dir.'/key.pem'],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
        );
        if (!\is_resource($process)) {
            self::removeFiles($dir);
            throw new \RuntimeException('Could not start the TLS server.');
        }

        $port = fgets($pipes[1]);
        $server = new self(false !== $port && ctype_digit(trim($port)) ? (int) trim($port) : 0, $process, $pipes, $dir);
        if (0 === $server->port) {
            $error = stream_get_contents($pipes[2]);
            $server->stop();
            throw new \RuntimeException('The TLS server did not start: '.$error);
        }

        return $server;
    }

    /**
     * A port nothing listens on (bound, then released straight away).
     */
    public static function closedPort(): int
    {
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        \assert(false !== $socket);
        $name = (string) stream_socket_get_name($socket, false);
        fclose($socket);

        return (int) substr($name, (int) strrpos($name, ':') + 1);
    }

    public function stop(): void
    {
        foreach ($this->pipes as $pipe) {
            fclose($pipe);
        }
        $this->pipes = [];
        // Closing stdin already makes the server exit; terminate in case it is mid-handshake.
        proc_terminate($this->process);
        proc_close($this->process);
        self::removeFiles($this->dir);
    }

    private static function removeFiles(string $dir): void
    {
        @unlink($dir.'/cert.pem');
        @unlink($dir.'/key.pem');
        @rmdir($dir);
    }
}
