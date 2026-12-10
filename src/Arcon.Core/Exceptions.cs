namespace Arcon.Core;

/// <summary>Base type for all Arcon domain errors. Messages never contain secrets or raw paths.</summary>
public abstract class ArconException : Exception
{
    protected ArconException(string message) : base(message) { }
    protected ArconException(string message, Exception inner) : base(message, inner) { }
}

/// <summary>Wrong master password / secret key, or any AEAD authentication failure on unlock.</summary>
public sealed class AuthenticationFailedException : ArconException
{
    public AuthenticationFailedException() : base("Could not unlock the vault: the master password or Secret Key is incorrect.") { }
    public AuthenticationFailedException(string message) : base(message) { }
}

/// <summary>The vault bytes are malformed, failed authentication, or failed internal consistency checks.</summary>
public sealed class VaultCorruptException : ArconException
{
    public VaultCorruptException(string message) : base(message) { }
    public VaultCorruptException(string message, Exception inner) : base(message, inner) { }
}

/// <summary>An older (replayed) or non-monotonic vault revision was presented.</summary>
public sealed class RollbackDetectedException : ArconException
{
    public RollbackDetectedException(string message) : base(message) { }
}

/// <summary>
/// The remote vault carries the same vault id but a different authenticated header, i.e. it was re-keyed (master password
/// change, Secret Key or Vault Key rotation). It cannot be opened or merged with this device's key set, so it is refused
/// rather than reported as corruption; replacing the remote is an explicit, user-confirmed action. See docs/03 §2.
/// </summary>
public sealed class VaultReKeyedException : ArconException
{
    public VaultReKeyedException(string message) : base(message) { }
}

/// <summary>The container asks for a format/KDF we do not implement, or KDF parameters below the enforced floor.</summary>
public sealed class UnsupportedFormatVersionException : ArconException
{
    public UnsupportedFormatVersionException(string message) : base(message) { }
}

/// <summary>Base type for device-key (keystore) failures. Messages never contain key material.</summary>
public class KeystoreException : ArconException
{
    public KeystoreException(string message) : base(message) { }
    public KeystoreException(string message, Exception inner) : base(message, inner) { }
}

/// <summary>The platform has no usable keystore, or its device key is gone. Quick unlock must stay off.</summary>
public sealed class KeystoreUnavailableException : KeystoreException
{
    public KeystoreUnavailableException(string message) : base(message) { }
}
