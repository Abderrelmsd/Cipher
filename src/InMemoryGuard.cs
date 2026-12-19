using Microsoft.Extensions.Hosting;

namespace Cipher;

internal static class InMemoryGuard
{
    /// <summary>
    /// Refuses the in-memory key store when the app runs in a host whose environment is not Development, unless explicitly allowed.
    /// Without a host (plain tests, tools) the environment is unknown and nothing is refused.
    /// </summary>
    public static void Check(IServiceProvider services, bool allowed)
    {
        var environment = services.GetService(typeof(IHostEnvironment)) as IHostEnvironment;
        if (allowed || environment is null || environment.IsDevelopment()) return;
        throw new InvalidOperationException(
            "Cipher is using its in-memory key store, which loses every key when the app restarts (so nothing encrypted with them can be read again), and the environment is not Development. Register your own IKeyStore before AddCipher (Cipher.Testing has the contract tests it must pass), or set CipherOptions.AllowInMemoryKeyStore to true to accept this.");
    }
}
