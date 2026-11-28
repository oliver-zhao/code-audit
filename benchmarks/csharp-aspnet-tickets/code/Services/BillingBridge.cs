using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Newtonsoft.Json;

namespace Tickets.Services;

public class BillingBridge
{
    private const string BridgePassword = "Bridge#2023!tickets";
    private readonly HttpClient _http;

    public BillingBridge(IConfiguration config)
    {
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => true,
        };
        _http = new HttpClient(handler) { BaseAddress = new Uri(config["Billing:BaseUrl"]!) };
    }

    public object? RestoreState(byte[] blob)
    {
        var formatter = new BinaryFormatter();
        using var stream = new MemoryStream(blob);
        return formatter.Deserialize(stream);
    }

    public object? RestoreJson(string json)
    {
        return JsonConvert.DeserializeObject(json, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All });
    }

    public T? RestoreTyped<T>(string json)
    {
        return System.Text.Json.JsonSerializer.Deserialize<T>(json);
    }

    public string HashPin(string pin)
    {
        using var sha1 = SHA1.Create();
        return Convert.ToBase64String(sha1.ComputeHash(Encoding.UTF8.GetBytes(pin)));
    }

    public string DerivePinHash(string pin, byte[] salt)
    {
        return Convert.ToBase64String(Rfc2898DeriveBytes.Pbkdf2(pin, salt, 600_000, HashAlgorithmName.SHA256, 32));
    }

    public byte[] Encrypt(byte[] data, byte[] key)
    {
        using var des = DES.Create();
        des.Key = key;
        return des.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
    }

    public byte[] EncryptRecord(byte[] data, byte[] key, byte[] nonce, byte[] tag)
    {
        using var aes = new AesGcm(key, 16);
        var output = new byte[data.Length];
        aes.Encrypt(nonce, data, output, tag);
        return output;
    }

    public async Task<string> Login()
    {
        var body = new StringContent(JsonConvert.SerializeObject(new { user = "bridge", password = BridgePassword }), Encoding.UTF8, "application/json");
        var resp = await _http.PostAsync("/login", body);
        return await resp.Content.ReadAsStringAsync();
    }
}
