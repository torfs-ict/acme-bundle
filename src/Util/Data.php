<?php

declare(strict_types=1);

namespace TorfsIct\Acme\Util;

/**
 * Typed reads from decoded JSON/YAML, so every API response and config value
 * is checked once at the boundary instead of trusted as `mixed`.
 */
final class Data
{
    /**
     * @param array<array-key, mixed> $data
     */
    public static function string(array $data, string $key, string $context): string
    {
        $value = $data[$key] ?? null;
        if (\is_int($value)) {
            return (string) $value;
        }
        if (!\is_string($value) || '' === $value) {
            throw new \UnexpectedValueException(\sprintf('%s: "%s" must be a non-empty string.', $context, $key));
        }

        return $value;
    }

    /**
     * @param array<array-key, mixed> $data
     */
    public static function optionalString(array $data, string $key, string $context): ?string
    {
        return null === ($data[$key] ?? null) ? null : self::string($data, $key, $context);
    }

    /**
     * @param array<array-key, mixed> $data
     */
    public static function int(array $data, string $key, string $context): int
    {
        $value = $data[$key] ?? null;
        if (\is_string($value) && ctype_digit($value)) {
            return (int) $value;
        }
        if (!\is_int($value)) {
            throw new \UnexpectedValueException(\sprintf('%s: "%s" must be an integer.', $context, $key));
        }

        return $value;
    }

    /**
     * @param array<array-key, mixed> $data
     */
    public static function bool(array $data, string $key, string $context, bool $default): bool
    {
        $value = $data[$key] ?? $default;
        if (!\is_bool($value)) {
            throw new \UnexpectedValueException(\sprintf('%s: "%s" must be true or false.', $context, $key));
        }

        return $value;
    }

    /**
     * @param array<array-key, mixed> $data
     *
     * @return array<array-key, mixed>
     */
    public static function array(array $data, string $key, string $context): array
    {
        $value = $data[$key] ?? null;
        if (!\is_array($value)) {
            throw new \UnexpectedValueException(\sprintf('%s: "%s" must be a map or list.', $context, $key));
        }

        return $value;
    }

    /**
     * @param array<array-key, mixed> $data
     *
     * @return array<array-key, mixed>
     */
    public static function optionalArray(array $data, string $key, string $context): array
    {
        return null === ($data[$key] ?? null) ? [] : self::array($data, $key, $context);
    }

    /**
     * @param array<array-key, mixed> $data
     *
     * @return list<string>
     */
    public static function stringList(array $data, string $key, string $context): array
    {
        $list = [];
        foreach (self::optionalArray($data, $key, $context) as $item) {
            if (!\is_string($item) || '' === $item) {
                throw new \UnexpectedValueException(\sprintf('%s: every entry of "%s" must be a non-empty string.', $context, $key));
            }
            $list[] = $item;
        }

        return $list;
    }

    /**
     * @param array<array-key, mixed> $data
     *
     * @return list<array<array-key, mixed>>
     */
    public static function mapList(array $data, string $key, string $context): array
    {
        $list = [];
        foreach (self::optionalArray($data, $key, $context) as $item) {
            if (!\is_array($item)) {
                throw new \UnexpectedValueException(\sprintf('%s: every entry of "%s" must be a map.', $context, $key));
            }
            $list[] = $item;
        }

        return $list;
    }

    /**
     * @return array<array-key, mixed>
     */
    public static function decodeJson(string $json, string $context): array
    {
        try {
            $data = json_decode($json, true, 512, \JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new \UnexpectedValueException(\sprintf('%s: invalid JSON (%s).', $context, $e->getMessage()), 0, $e);
        }
        if (!\is_array($data)) {
            throw new \UnexpectedValueException(\sprintf('%s: expected a JSON object or array.', $context));
        }

        return $data;
    }
}
