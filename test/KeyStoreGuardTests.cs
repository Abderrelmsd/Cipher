using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Cipher.Encryption;
using Cipher.Keys;
using Cipher.Testing;

namespace Cipher.Tests;

public class KeyStoreGuardTests
{
    private sealed class FakeEnvironment(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "Tests";
        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private static ServiceProvider Build(string? environment, Action<CipherOptions>? configure = null)
    {
        var s = new ServiceCollection();
        s.AddCipher(configure);
        if (environment is not null) s.AddSingleton<IHostEnvironment>(new FakeEnvironment(environment));
        return s.BuildServiceProvider();
    }

    [Fact]
    public void In_memory_store_is_refused_in_production() =>
        Assert.Throws<InvalidOperationException>(() => Build("Production").GetRequiredService<IKeyStore>());

    [Fact]
    public void In_memory_store_is_refused_when_a_service_needs_it() =>
        Assert.Throws<InvalidOperationException>(() => Build("Production").GetRequiredService<IEncryptionService>());

    [Fact]
    public void In_memory_store_is_allowed_in_development() =>
        Assert.IsType<InMemoryKeyStore>(Build("Development").GetRequiredService<IKeyStore>());

    [Fact]
    public void In_memory_store_is_allowed_in_production_when_opted_in() =>
        Assert.IsType<InMemoryKeyStore>(Build("Production", o => o.AllowInMemoryKeyStore = true).GetRequiredService<IKeyStore>());

    [Fact]
    public void In_memory_store_is_allowed_without_a_host() =>
        Assert.IsType<InMemoryKeyStore>(Build(null).GetRequiredService<IKeyStore>());

    [Fact]
    public void A_registered_store_is_never_refused()
    {
        var s = new ServiceCollection();
        s.AddSingleton<IKeyStore>(new InMemoryKeyStore());
        s.AddCipher();
        s.AddSingleton<IHostEnvironment>(new FakeEnvironment("Production"));
        using var sp = s.BuildServiceProvider();
        Assert.NotNull(sp.GetRequiredService<IKeyStore>());
    }
}

public class KeyStoreContractTests
{
    [Fact]
    public Task In_memory_store_satisfies_the_contract() => KeyStoreContract.VerifyAsync(() => _shared);

    private static readonly InMemoryKeyStore _shared = new();

    [Fact]
    public async Task A_store_that_reuses_version_numbers_fails_the_contract()
    {
        var ex = await Assert.ThrowsAsync<ContractViolationException>(() => KeyStoreContract.VerifyAsync(() => new ResetsOnRevoke(new InMemoryKeyStore())));
        Assert.Contains("version", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    // Returns version 1 again after a revoke by forgetting the key id entirely.
    private sealed class ResetsOnRevoke(InMemoryKeyStore inner) : IKeyStore
    {
        private readonly HashSet<string> _revokedIds = [];
        private InMemoryKeyStore _inner = inner;
        public Task<CryptoKey> GetActiveAsync(string keyId, CancellationToken ct = default) => _inner.GetActiveAsync(keyId, ct);
        public Task<CryptoKey> GetAsync(string keyId, int version, CancellationToken ct = default) => _inner.GetAsync(keyId, version, ct);
        public Task<CryptoKey> RotateAsync(string keyId, KeyKind kind = KeyKind.Symmetric, CancellationToken ct = default)
        {
            if (_revokedIds.Remove(keyId)) _inner = new InMemoryKeyStore();
            return _inner.RotateAsync(keyId, kind, ct);
        }
        public async Task RevokeAsync(string keyId, int version, CancellationToken ct = default)
        {
            await _inner.RevokeAsync(keyId, version, ct);
            _revokedIds.Add(keyId);
        }
    }
}
