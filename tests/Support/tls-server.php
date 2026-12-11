<?php

declare(strict_types=1);

/*
 * A minimal TLS server for TlsProbeTest: serves one certificate on 127.0.0.1
 * at a random port, prints the port, and completes handshakes until killed or
 * until its stdin closes (so it never outlives the test process).
 *
 *   php tls-server.php <certificate file> <key file>
 */

$args = is_array($_SERVER['argv'] ?? null) ? $_SERVER['argv'] : [];
$context = stream_context_create(['ssl' => ['local_cert' => $args[1] ?? '', 'local_pk' => $args[2] ?? '']]);
$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr, \STREAM_SERVER_BIND | \STREAM_SERVER_LISTEN, $context);
if (false === $server) {
    fwrite(\STDERR, "Could not listen: {$errstr}\n");
    exit(1);
}

$name = (string) stream_socket_get_name($server, false);
fwrite(\STDOUT, substr($name, (int) strrpos($name, ':') + 1)."\n");
fflush(\STDOUT);

while (true) {
    $read = [$server, \STDIN];
    $write = $except = null;
    if (false === @stream_select($read, $write, $except, null)) {
        exit(1);
    }
    if (in_array(\STDIN, $read, true)) {
        exit(0); // nothing is ever written to stdin: readable means the parent closed it
    }
    if (!in_array($server, $read, true)) {
        continue;
    }

    $client = @stream_socket_accept($server, 5);
    if (false === $client) {
        continue;
    }
    stream_set_timeout($client, 5);
    // Fails when the client rejects the certificate; that's expected.
    @stream_socket_enable_crypto($client, true, \STREAM_CRYPTO_METHOD_TLS_SERVER);
    @fclose($client);
}
