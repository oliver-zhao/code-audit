using System.Data;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Xml;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using Tickets.Services;

namespace Tickets.Controllers;

[ApiController]
[Route("api/tickets")]
[Authorize]
public class TicketsController : ControllerBase
{
    private const string AttachmentRoot = "/srv/tickets/attachments";
    private readonly TicketsDb _db;
    private readonly SqlConnection _sql;
    private readonly ILogger<TicketsController> _log;

    public TicketsController(TicketsDb db, SqlConnection sql, ILogger<TicketsController> log)
    {
        _db = db;
        _sql = sql;
        _log = log;
    }

    [HttpGet("search")]
    public IActionResult Search(string q)
    {
        var cmd = new SqlCommand("SELECT Id, Title FROM Tickets WHERE Title LIKE '%" + q + "%'", _sql);
        using var reader = cmd.ExecuteReader();
        return Ok(Read(reader));
    }

    [HttpGet("by-status")]
    public IActionResult ByStatus(string status)
    {
        var cmd = new SqlCommand("SELECT Id, Title FROM Tickets WHERE Status = @status", _sql);
        cmd.Parameters.AddWithValue("@status", status);
        using var reader = cmd.ExecuteReader();
        return Ok(Read(reader));
    }

    [HttpGet("by-queue")]
    public IActionResult ByQueue(string queue)
    {
        var rows = _db.Tickets.FromSqlRaw($"SELECT * FROM Tickets WHERE Queue = '{queue}'").ToList();
        return Ok(rows);
    }

    [HttpGet("by-owner")]
    public IActionResult ByOwner(string owner)
    {
        var rows = _db.Tickets.FromSqlInterpolated($"SELECT * FROM Tickets WHERE Owner = {owner}").ToList();
        return Ok(rows);
    }

    [HttpGet("{id:int}/attachment")]
    public IActionResult Attachment(int id, string name)
    {
        var path = Path.Combine(AttachmentRoot, id.ToString(), name);
        return PhysicalFile(path, "application/octet-stream");
    }

    [HttpGet("{id:int}/attachment-file")]
    public IActionResult AttachmentFile(int id, string name)
    {
        var root = Path.GetFullPath(Path.Combine(AttachmentRoot, id.ToString()));
        var full = Path.GetFullPath(Path.Combine(root, name));
        if (!full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        {
            return BadRequest();
        }
        return PhysicalFile(full, "application/octet-stream");
    }

    [HttpPost("{id:int}/export")]
    public IActionResult Export(int id, string format)
    {
        var psi = new ProcessStartInfo("cmd.exe", "/c ticket-export.exe " + id + " --format " + format);
        Process.Start(psi)!.WaitForExit();
        return NoContent();
    }

    [HttpPost("{id:int}/export-archive")]
    public IActionResult ExportArchive(int id)
    {
        var psi = new ProcessStartInfo("ticket-export") { UseShellExecute = false };
        psi.ArgumentList.Add(id.ToString());
        Process.Start(psi)!.WaitForExit();
        return NoContent();
    }

    [HttpPost("import")]
    public IActionResult Import([FromBody] string xml)
    {
        var doc = new XmlDocument { XmlResolver = new XmlUrlResolver() };
        doc.LoadXml(xml);
        return Ok(doc.DocumentElement?.ChildNodes.Count);
    }

    [HttpPost("import-batch")]
    public IActionResult ImportBatch([FromBody] string xml)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
        using var reader = XmlReader.Create(new StringReader(xml), settings);
        var doc = new XmlDocument();
        doc.Load(reader);
        return Ok(doc.DocumentElement?.ChildNodes.Count);
    }

    [HttpGet("{id:int}/print")]
    public ContentResult Print(int id, string title)
    {
        return Content("<html><body><h1>" + title + "</h1></body></html>", "text/html");
    }

    [HttpGet("{id:int}/print-label")]
    public ContentResult PrintLabel(int id, string title)
    {
        return Content("<html><body><h1>" + System.Net.WebUtility.HtmlEncode(title) + "</h1></body></html>", "text/html");
    }

    [AllowAnonymous]
    [HttpGet("go")]
    public IActionResult Go(string returnUrl)
    {
        return Redirect(returnUrl);
    }

    [AllowAnonymous]
    [HttpGet("go-local")]
    public IActionResult GoLocal(string returnUrl)
    {
        return LocalRedirect(Url.IsLocalUrl(returnUrl) ? returnUrl : "/");
    }

    [HttpPost("{id:int}/token")]
    public IActionResult Token(int id)
    {
        var rng = new Random();
        var token = rng.Next().ToString("x8") + rng.Next().ToString("x8");
        return Ok(new { id, token });
    }

    [HttpPost("{id:int}/share-token")]
    public IActionResult ShareToken(int id)
    {
        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        return Ok(new { id, token });
    }

    [HttpGet("{id:int}/checksum")]
    public IActionResult Checksum(int id)
    {
        var bytes = Encoding.UTF8.GetBytes(id.ToString());
        return Ok(Convert.ToHexString(SHA256.HashData(bytes)));
    }

    private static List<object> Read(IDataReader reader)
    {
        var rows = new List<object>();
        while (reader.Read())
        {
            rows.Add(new { Id = reader.GetInt32(0), Title = reader.GetString(1) });
        }
        return rows;
    }
}
