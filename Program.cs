using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;

var port = Environment.GetEnvironmentVariable("PORT") ?? "5000";

// Shared site password, set as an environment variable on the host (never in the code).
var sitePassword = Environment.GetEnvironmentVariable("SITE_PASSWORD");

const string AuthCookie = "site_auth";

// Cookie value derived from the password: changing SITE_PASSWORD signs everyone out.
string? expectedToken = string.IsNullOrEmpty(sitePassword)
    ? null
    : Convert.ToHexString(HMACSHA256.HashData(
        Encoding.UTF8.GetBytes(sitePassword), Encoding.UTF8.GetBytes("site-auth-v1")));

static bool FixedTimeEquals(string a, string b) =>
    CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseUrls($"http://0.0.0.0:{port}");

// Limit password guesses: 5 attempts per minute per client address.
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.AddPolicy("login", ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 5, Window = TimeSpan.FromMinutes(1) }));
});

var app = builder.Build();

app.UseRateLimiter();

// Password gate: runs before static files, so every page and API call is protected.
app.Use(async (ctx, next) =>
{
    var path = ctx.Request.Path;

    // Left open: the host's health check and the login form itself.
    if (path.Equals("/health") || path.Equals("/login"))
    {
        await next();
        return;
    }

    if (expectedToken is null)
    {
        // Fail closed: no password configured means the site stays locked.
        ctx.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
        await ctx.Response.WriteAsync("Site password not configured.");
        return;
    }

    if (ctx.Request.Cookies.TryGetValue(AuthCookie, out var token) && FixedTimeEquals(token, expectedToken))
    {
        await next();
        return;
    }

    ctx.Response.Redirect("/login");
});

app.MapGet("/login", () => Results.Content(LoginPage(false), "text/html"));

app.MapPost("/login", (HttpContext ctx, [Microsoft.AspNetCore.Mvc.FromForm] string? password) =>
{
    if (expectedToken is null || sitePassword is null)
        return Results.Content("Site password not configured.", "text/plain", statusCode: 503);

    if (password is null || !FixedTimeEquals(password, sitePassword))
        return Results.Content(LoginPage(true), "text/html", statusCode: 401);

    ctx.Response.Cookies.Append(AuthCookie, expectedToken, new CookieOptions
    {
        HttpOnly = true,
        Secure = !app.Environment.IsDevelopment(),
        SameSite = SameSiteMode.Lax,
        MaxAge = TimeSpan.FromDays(30),
    });
    return Results.Redirect("/");
}).RequireRateLimiting("login").DisableAntiforgery();

app.MapPost("/logout", (HttpContext ctx) =>
{
    ctx.Response.Cookies.Delete(AuthCookie);
    return Results.Redirect("/login");
}).DisableAntiforgery();

app.UseDefaultFiles();
app.UseStaticFiles();

app.MapGet("/api/hello", (string? name) =>
    Results.Ok(new { message = $"Hello, {name ?? "world"}!", time = DateTime.UtcNow }));

app.MapGet("/health", () => Results.Ok("ok"));

app.Run();

static string LoginPage(bool failed) => $$"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Password</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-content:center;background:#000;color:#0f0;font:16px monospace}
form{display:grid;gap:12px;width:min(320px,90vw)}
input,button{font:inherit;background:#000;color:#0f0;border:1px solid #0f0;padding:8px}
button{cursor:pointer}
p{margin:0;color:#f44}
</style>
</head>
<body>
<form method="post" action="/login">
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" autofocus required>
{{(failed ? "<p>Incorrect password.</p>" : "")}}
<button type="submit">Enter</button>
</form>
</body>
</html>
""";
