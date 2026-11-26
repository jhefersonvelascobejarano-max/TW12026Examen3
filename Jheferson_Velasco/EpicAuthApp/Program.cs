using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OAuth;

var builder = WebApplication.CreateBuilder(args);

var clientId = builder.Configuration["EpicGames:ClientId"] ?? "";
var clientSecret = builder.Configuration["EpicGames:ClientSecret"] ?? "";

builder.Services.AddAuthentication(options =>
{
    options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = "EpicGames";
})
.AddCookie(options =>
{
    options.Cookie.Name = "EpicExamSession";
    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Lax;
})
.AddOAuth("EpicGames", options =>
{
    options.ClientId = clientId;
    options.ClientSecret = clientSecret;
    options.CallbackPath = "/signin-epic";
    options.AuthorizationEndpoint = "https://www.epicgames.com/id/authorize";
    options.TokenEndpoint = "https://api.epicgames.dev/epic/oauth/v1/token";
    options.Scope.Add("basic_profile");
    options.SaveTokens = true;

    if (builder.Environment.IsDevelopment())
    {
        options.BackchannelHttpHandler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
        };
    }

    options.Events = new OAuthEvents
    {
        OnCreatingTicket = async context =>
        {
            string? accountId = null;
            var root = context.TokenResponse.Response?.RootElement;
            if (root.HasValue && root.Value.TryGetProperty("account_id", out var accProp))
            {
                accountId = accProp.GetString();
            }

            var displayName = accountId ?? "EpicUser";

            if (!string.IsNullOrEmpty(context.AccessToken) && !string.IsNullOrEmpty(accountId))
            {
                HttpClientHandler? handler = null;
                if (builder.Environment.IsDevelopment())
                {
                    handler = new HttpClientHandler
                    {
                        ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
                    };
                }

                using var client = handler is not null ? new HttpClient(handler) : new HttpClient();
                client.DefaultRequestHeaders.Authorization =
                    new AuthenticationHeaderValue("Bearer", context.AccessToken);

                var profileUrl = $"https://api.epicgames.dev/epic/id/v1/accounts?accountId={Uri.EscapeDataString(accountId)}";
                var response = await client.GetAsync(profileUrl, context.HttpContext.RequestAborted);
                if (response.IsSuccessStatusCode)
                {
                    var json = await response.Content.ReadAsStringAsync(context.HttpContext.RequestAborted);
                    using var doc = JsonDocument.Parse(json);
                    if (doc.RootElement.ValueKind == JsonValueKind.Array && doc.RootElement.GetArrayLength() > 0)
                    {
                        var first = doc.RootElement[0];
                        if (first.TryGetProperty("displayName", out var nameProp) && !string.IsNullOrWhiteSpace(nameProp.GetString()))
                        {
                            displayName = nameProp.GetString()!;
                        }
                    }
                }

                handler?.Dispose();
            }

            var claims = new List<Claim>
            {
                new Claim(ClaimTypes.NameIdentifier, accountId ?? displayName),
                new Claim(ClaimTypes.Name, displayName),
                new Claim("auth_provider", "EpicGames")
            };

            var identity = new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme);
            context.Principal = new ClaimsPrincipal(identity);
        }
    };
});

builder.Services.AddAuthorization();

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/", (HttpContext ctx) =>
{
    var isAuth = ctx.User.Identity?.IsAuthenticated == true;
    var provider = ctx.User.FindFirst("auth_provider")?.Value ?? "Ninguno";
    var userName = isAuth ? ctx.User.Identity?.Name : "Invitado";
    var accountId = isAuth ? ctx.User.FindFirst(ClaimTypes.NameIdentifier)?.Value : null;

    return Results.Ok(new
    {
        authenticated = isAuth,
        provider,
        userName,
        accountId
    });
});

app.MapGet("/login/epic", () =>
    Results.Challenge(new AuthenticationProperties { RedirectUri = "/" }, new[] { "EpicGames" }));

app.MapGet("/me", (HttpContext ctx) =>
{
    if (ctx.User.Identity?.IsAuthenticated != true)
    {
        return Results.Unauthorized();
    }

    return Results.Ok(new
    {
        authenticated = true,
        provider = ctx.User.FindFirst("auth_provider")?.Value,
        userName = ctx.User.Identity?.Name,
        accountId = ctx.User.FindFirst(ClaimTypes.NameIdentifier)?.Value
    });
}).RequireAuthorization();

app.MapPost("/logout", async (HttpContext ctx) =>
{
    await ctx.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
    return Results.Ok(new { message = "Sesion cerrada" });
});

app.Run("http://localhost:5000");