using Microsoft.Web.Administration;
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using static System.Runtime.InteropServices.JavaScript.JSType;

namespace WindowsHelperFunctions
{
  [SupportedOSPlatform("windows")]
  public static class IISWebHelper
  {
    [UnmanagedCallersOnly(EntryPoint = "get_binding_buffer")]
    public static int GetBindingBuffer(
      nint outputBuffer, int outputBufferLength,
      nint errorBuffer, int errorBufferLength)
    {
      // Make sure we're being called from windows
      if (!OperatingSystem.IsWindows())
      {
        SharedFunctions.WriteError(errorBuffer, errorBufferLength, "This libarary will only work on Windows.");
        return -2;
      }

      string bindings;

      try
      {
        bindings = GetBindings();
      }
      catch (Exception ex)
      {
        SharedFunctions.WriteError(errorBuffer, errorBufferLength, ex.Message);
        return -1;
      }

      // Get the bytes so we can write to the buffer
      var bindingsBytes = Encoding.UTF8.GetBytes(bindings);

      if (bindingsBytes.Length != outputBufferLength)
      {
        SharedFunctions.WriteError(errorBuffer, errorBufferLength, "Output buffer is the wrong size.");
        return -1;
      }

      Marshal.Copy(bindingsBytes, 0, outputBuffer, outputBufferLength);
      return 0;

    }

    [UnmanagedCallersOnly(EntryPoint = "get_binding_buffer_size")]
    public static int GetBindingBufferSize(nint errorBuffer, int errorBufferLength)
    {
      // Make sure we're being called from windows
      if (!OperatingSystem.IsWindows())
      {
        SharedFunctions.WriteError(errorBuffer, errorBufferLength, "This libarary will only work on Windows.");
        return -2;
      }

      try
      {
        return Encoding.UTF8.GetByteCount(GetBindings());
      }
      catch (Exception e)
      {
        // If anything goes wrong, return -1 to indicate an error.
        SharedFunctions.WriteError(errorBuffer, errorBufferLength, e.Message);
        return -1;
      }
    }

    public static string GetBindings()
    {
      using var stream = new MemoryStream();
      using (var writer = new Utf8JsonWriter(stream))
      {
        var serverManager = new ServerManager();
        SiteCollection sites = serverManager.Sites;


        writer.WriteStartArray();

        foreach (var site in sites)
        {
          writer.WriteStartObject();
          writer.WriteString("envHostname", Environment.MachineName);
          writer.WriteString("dnsHostname", System.Net.Dns.GetHostName());
          writer.WriteString("dnsHostentry", System.Net.Dns.GetHostEntry("").HostName);
          writer.WriteString("siteName", site.Name);
          writer.WriteStartArray("bindings");
          foreach (var binding in site.Bindings)
          {
            writer.WriteStartObject();
            writer.WriteString("protocol", binding.Protocol);
            writer.WriteString("hostname", binding.Host);
            writer.WriteString("certificateStoreName", binding.CertificateStoreName);
            writer.WriteStartArray("applications");
            foreach (var application in site.Applications)
            {
              writer.WriteStartObject();
              writer.WriteString("path", application.Path);
              writer.WriteStartArray("virtualDirectories");
              foreach (var virtualDirectory in application.VirtualDirectories)
              {
                writer.WriteStartObject();
                writer.WriteString("path", virtualDirectory.Path);
                writer.WriteString("physicalPath", virtualDirectory.PhysicalPath);
                writer.WriteEndObject();
              }
              writer.WriteEndArray();
              writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WriteEndObject();
          }
          writer.WriteEndArray();
          writer.WriteEndObject();
        }
        writer.WriteEndArray();
      }
      return Encoding.UTF8.GetString(stream.ToArray());
    }

    [UnmanagedCallersOnly(EntryPoint = "restart_iis_site")]
    public static int RestartIisSite(
      nint siteIdentifierBuffer, int siteIdentifierBufferLength,
      nint errorBuffer, int errorBufferLength)
    {
      if (siteIdentifierBuffer == 0 || siteIdentifierBufferLength <= 0)
      {
        SharedFunctions.WriteError(errorBuffer, errorBufferLength, "Zero length buffer passed to RestartIisSite");
        return -1;
      }
        

      byte[] siteIdentifierBytes = new byte[siteIdentifierBufferLength];
      Marshal.Copy(siteIdentifierBuffer, siteIdentifierBytes, 0, siteIdentifierBufferLength);

      string siteIdentifier = Encoding.UTF8.GetString(siteIdentifierBytes);

      var serverManager = new ServerManager();
      SiteCollection sites = serverManager.Sites;

      bool matchFound = false;

      foreach (var site in sites)
      {
        if (site.Name == siteIdentifier)
        {
          matchFound = true;
          site.Stop();
          site.Start();
        }
      }

      if (matchFound)
      {
        return 0;
      } else
      {
        SharedFunctions.WriteError(errorBuffer, errorBufferLength, $"Site {siteIdentifier} not found.");
        return -1;
      }
    }
  }
}

