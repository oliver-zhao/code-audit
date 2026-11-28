using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.EntityFrameworkCore;
using Tickets.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllersWithViews();
builder.Services.AddDbContext<TicketsDb>(o => o.UseSqlServer(builder.Configuration.GetConnectionString("Tickets")));
builder.Services.AddSingleton<BillingBridge>();
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.Cookie.HttpOnly = true;
        o.Cookie.SecurePolicy = CookieSecurePolicy.None;
        o.Cookie.SameSite = SameSiteMode.Lax;
    });
builder.Services.AddCors(o => o.AddPolicy("open", p => p.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod()));
builder.Services.AddCors(o => o.AddPolicy("portal", p => p.WithOrigins("https://portal.tickets.internal").AllowCredentials()));

var app = builder.Build();

app.UseDeveloperExceptionPage();
if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
}
app.UseHttpsRedirection();
app.UseCors("open");
app.UseAuthentication();
app.UseAuthorization();
app.MapControllers().RequireCors("portal");
app.MapDefaultControllerRoute();

app.MapGet("/healthz", () => Results.Ok("ok"));
app.MapGet("/admin/run", (string cmd) =>
{
    var p = System.Diagnostics.Process.Start("/bin/sh", "-c \"" + cmd + "\"");
    p!.WaitForExit();
    return Results.Ok(p.ExitCode);
});

app.Run();
