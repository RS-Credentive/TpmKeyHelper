using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using WindowsHelperFunctions;

namespace WindowsHelperFunctions.Tests;

[SupportedOSPlatform("windows")]
public sealed class TpmKeyHelperTests : IDisposable
{
  [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
  private delegate int GenerateTpmKeyDelegate(
    nint aliasPtr, nint containerPtr, nint subjectDnPtr,
    nint errorBuffer, int errorBufferSize);

  private GenerateTpmKeyDelegate generateTpmKeyFunctionPointer;
  private readonly String alias;
  private nint aliasPtr;
  private readonly String container;
  private nint containerPtr;
  private readonly String subject;
  private nint subjectDnPtr;
  private int errorBufferLength = 1024;
  private nint errorBuffer;

  public TpmKeyHelperTests()
  {
    MethodInfo methodInfo = typeof(TpmKeyHelper).GetMethod("GenerateTpmKey", BindingFlags.Public | BindingFlags.Static)
        ?? throw new InvalidOperationException("GenerateTpmKey method not found.");
    var functionPointer = methodInfo.MethodHandle.GetFunctionPointer();
    generateTpmKeyFunctionPointer = Marshal.GetDelegateForFunctionPointer<GenerateTpmKeyDelegate>(functionPointer);

    alias = $"test-tpm-key-{Guid.NewGuid()}";
    aliasPtr = Marshal.StringToCoTaskMemUTF8(alias);
    container = $"TestTpmContainer-{Guid.NewGuid()}";
    containerPtr = Marshal.StringToCoTaskMemUTF8(container);
    subject = "CN=XUnitTpmTest";
    subjectDnPtr = Marshal.StringToCoTaskMemUTF8(subject);
    errorBuffer = Marshal.AllocHGlobal(errorBufferLength);
  }

  public void Dispose()
  {
    Marshal.FreeCoTaskMem(aliasPtr);
    Marshal.FreeCoTaskMem(containerPtr);
    Marshal.FreeCoTaskMem(subjectDnPtr);
    Marshal.FreeHGlobal(errorBuffer);
  }

  [Theory]
  [InlineData(0, "aliasPtr")]
  [InlineData(1, "containerPtr")]
  [InlineData(2, "subjectDnPtr")]
  public void GenerateTpmKey_ReturnsErrorWhenARequiredArgumentIsMissing(
      int missingArgumentIndex,
      string expectedParameterName)
  {
    int result = generateTpmKeyFunctionPointer(
        missingArgumentIndex == 0 ? 0 : aliasPtr,
        missingArgumentIndex == 1 ? 0 : containerPtr,
        missingArgumentIndex == 2 ? 0 : subjectDnPtr,
        errorBuffer, errorBufferLength);


    Assert.Equal(-1, result);
    Assert.Equal(
      $"Missing argument {expectedParameterName}",
      Marshal.PtrToStringUTF8(errorBuffer));
  }

  [Fact]
  public void GenerateTpmKey_GeneratesKeySuccessfully()
  {
    int result = generateTpmKeyFunctionPointer(aliasPtr, containerPtr, subjectDnPtr, errorBuffer, 256);

    // Check that the result is 0, indicating success
    Assert.Equal(0, result);

    // Get the keystore (based on user privileges)
    X509Store keyStore;
    if (new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator))
    {
      keyStore = new X509Store(StoreName.My, StoreLocation.LocalMachine);
    }
    else
    {
      keyStore = new X509Store(StoreName.My, StoreLocation.CurrentUser);
    }

    keyStore.Open(OpenFlags.ReadOnly);

    // Get the list of certificates in the keystore with a friendly name that matches the unique alias we just created.
    var certificateList = keyStore.Certificates.Cast<X509Certificate2>().Where(cert => cert.FriendlyName == alias);

    // There should be exactly one certificate in the list, and it should not be empty.
    Assert.Single(certificateList);

    // Make sure the subject of the certificate matches what we passed in.
    Assert.Equal(certificateList.First().Subject, subject);

    if (certificateList.First().PublicKey.Oid.FriendlyName == "RSA")
    {
      if (certificateList.First().GetRSAPrivateKey() is RSACng cngKey)
      {
        Assert.Equal(container, cngKey.Key.KeyName);
      }
    }
    else if (certificateList.First().PublicKey.Oid.FriendlyName == "ECC")
    {
      if (certificateList.First().GetECDsaPrivateKey() is ECDsaCng cngKey)
      {
        Assert.Equal(container, cngKey.Key.KeyName);
      }
    }
  }
}
