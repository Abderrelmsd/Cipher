using Cipher.Keys;

namespace Cipher.Testing;

/// <summary>
/// The behaviour Cipher relies on from an <see cref="IKeyStore"/>. Call <see cref="VerifyAsync"/> from one test in your own test
/// project (any test framework); it throws <see cref="ContractViolationException"/> listing every failed check.
/// </summary>
/// <remarks>Every check uses a unique key id, so a durable store shared between runs is fine.</remarks>
public static class KeyStoreContract
{
    public static Task VerifyAsync(Func<IKeyStore> create, CancellationToken ct = default) =>
        Check.RunAllAsync("IKeyStore", Checks(create, ct));

    private static string Unique() => $"contract-{Guid.NewGuid():N}";

    private static async Task<bool> ThrowsAsync<T>(Func<Task> action) where T : Exception
    {
        try { await action(); return false; }
        catch (T) { return true; }
    }

    private static IEnumerable<(string, Func<Task>)> Checks(Func<IKeyStore> create, CancellationToken ct)
    {
        yield return ("GetActive throws CipherKeyNotFoundException for an unknown key", async () =>
        {
            Check.That(await ThrowsAsync<CipherKeyNotFoundException>(() => create().GetActiveAsync(Unique(), ct)), "GetActiveAsync must throw CipherKeyNotFoundException for a key that was never created.");
        });

        yield return ("Rotate creates version 1 as an active symmetric key of 32 bytes", async () =>
        {
            var store = create(); var id = Unique();
            var key = await store.RotateAsync(id, KeyKind.Symmetric, ct);
            Check.That(key.KeyId == id && key.Version == 1, "The first rotation must create version 1 of the named key.");
            Check.That(key.Kind == KeyKind.Symmetric && key.Status == KeyStatus.Active, "The new key must be Symmetric and Active.");
            Check.That(key.Material.Length == 32, "A symmetric key must have 32 bytes of material.");
            var active = await store.GetActiveAsync(id, ct);
            Check.That(active.Version == 1 && active.Material.SequenceEqual(key.Material), "GetActiveAsync must return the key that was created, material included.");
        });

        yield return ("Rotate retires the previous version and keeps it readable", async () =>
        {
            var store = create(); var id = Unique();
            var v1 = await store.RotateAsync(id, KeyKind.Symmetric, ct);
            var v2 = await store.RotateAsync(id, KeyKind.Symmetric, ct);
            Check.That(v2.Version > v1.Version && v2.Status == KeyStatus.Active, "A second rotation must create a higher, Active version.");
            Check.That(!v2.Material.SequenceEqual(v1.Material), "Each version must have its own new key material.");
            Check.That((await store.GetActiveAsync(id, ct)).Version == v2.Version, "GetActiveAsync must return the newest version.");
            var old = await store.GetAsync(id, v1.Version, ct);
            Check.That(old.Status == KeyStatus.Retired && old.Material.SequenceEqual(v1.Material), "The old version must be Retired, with its material unchanged, so old data can still be decrypted.");
        });

        yield return ("Get throws CipherKeyNotFoundException for a version that does not exist", async () =>
        {
            var store = create(); var id = Unique();
            await store.RotateAsync(id, KeyKind.Symmetric, ct);
            Check.That(await ThrowsAsync<CipherKeyNotFoundException>(() => store.GetAsync(id, 99, ct)), "GetAsync must throw CipherKeyNotFoundException for an unknown version.");
        });

        yield return ("EcdsaP256 keys are created with their own kind", async () =>
        {
            var key = await create().RotateAsync(Unique(), KeyKind.EcdsaP256, ct);
            Check.That(key.Kind == KeyKind.EcdsaP256 && key.Material.Length > 0, "An EcdsaP256 rotation must return an EcdsaP256 key with material.");
        });

        yield return ("Revoking a version makes it unusable", async () =>
        {
            var store = create(); var id = Unique();
            var v1 = await store.RotateAsync(id, KeyKind.Symmetric, ct);
            var v2 = await store.RotateAsync(id, KeyKind.Symmetric, ct);
            await store.RevokeAsync(id, v1.Version, ct);
            Check.That(await ThrowsAsync<CipherKeyRevokedException>(() => store.GetAsync(id, v1.Version, ct)), "GetAsync must throw CipherKeyRevokedException for a revoked version.");
            Check.That((await store.GetActiveAsync(id, ct)).Version == v2.Version, "Revoking an old version must not affect the active one.");
        });

        yield return ("Revoking the active version leaves no active version until the next rotation", async () =>
        {
            var store = create(); var id = Unique();
            var v1 = await store.RotateAsync(id, KeyKind.Symmetric, ct);
            await store.RevokeAsync(id, v1.Version, ct);
            Check.That(await ThrowsAsync<CipherKeyNotFoundException>(() => store.GetActiveAsync(id, ct)), "GetActiveAsync must throw CipherKeyNotFoundException when the active version was revoked.");
            var next = await store.RotateAsync(id, KeyKind.Symmetric, ct);
            Check.That(next.Version > v1.Version && next.Status == KeyStatus.Active, "Rotating after a revoke must create a higher, Active version (version numbers are never reused).");
        });

        yield return ("Different key ids are independent", async () =>
        {
            var store = create(); var a = Unique(); var b = Unique();
            await store.RotateAsync(a, KeyKind.Symmetric, ct); await store.RotateAsync(a, KeyKind.Symmetric, ct);
            var first = await store.RotateAsync(b, KeyKind.Symmetric, ct);
            Check.That(first.Version == 1, "A new key id must start at version 1 whatever other keys exist.");
        });

        yield return ("Concurrent rotations give every caller its own version and leave one active", async () =>
        {
            var store = create(); var id = Unique();
            var keys = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => Task.Run(() => store.RotateAsync(id, KeyKind.Symmetric, ct), ct)));
            Check.That(keys.Select(k => k.Version).Distinct().Count() == 16, "Concurrent rotations must produce distinct version numbers.");
            Check.That((await store.GetActiveAsync(id, ct)).Version == keys.Max(k => k.Version), "The highest version must be the active one after concurrent rotations.");
        });
    }
}
