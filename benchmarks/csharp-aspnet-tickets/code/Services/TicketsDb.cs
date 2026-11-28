using Microsoft.EntityFrameworkCore;

namespace Tickets.Services;

public class Ticket
{
    public int Id { get; set; }
    public string Title { get; set; } = "";
    public string Status { get; set; } = "open";
    public string Queue { get; set; } = "";
    public string Owner { get; set; } = "";
    public string Body { get; set; } = "";
}

public class TicketsDb : DbContext
{
    public TicketsDb(DbContextOptions<TicketsDb> options) : base(options) { }

    public DbSet<Ticket> Tickets => Set<Ticket>();
}
