using System.Net.Http.Headers;
using Coursework;
using Coursework.Server;

var builder = WebApplication.CreateBuilder(args);
if (string.IsNullOrEmpty(builder.Configuration["urls"]))
    builder.WebHost.UseUrls(Protocol.DefaultAddress);

builder.WebHost.ConfigureKestrel(options => options.Limits.MaxRequestBodySize = Protocol.MaxUploadBytes);
builder.Services.AddProblemDetails();

string root = Path.GetFullPath(builder.Configuration["DataDirectory"] ?? "data", builder.Environment.ContentRootPath);
var accounts = new AccountStore(Directory.CreateDirectory(Path.Combine(root, "accounts")).FullName);
var files = new FileStore(Directory.CreateDirectory(Path.Combine(root, "files")).FullName);
var sessions = new SessionStore();
var app = builder.Build();
app.UseExceptionHandler();

app.Use(async (context, next) =>
{
    var limit = context.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>();
    if (limit is { IsReadOnly: false } && context.Request.Path.StartsWithSegments("/api/auth"))
        limit.MaxRequestBodySize = 4096;
    context.Response.Headers.CacheControl = "no-store";
    await next(context);
});

app.MapPost("/api/auth/register", async (Credentials credentials, CancellationToken cancellationToken) =>
{
    if (!ValidCredentials(credentials))
        return Error(400, $"Логин {Protocol.LoginFormatHint}. Пароль должен содержать 8–128 символов.");

    return await accounts.RegisterAsync(credentials, cancellationToken)
        ? Results.StatusCode(StatusCodes.Status201Created)
        : Error(409, "Этот логин уже зарегистрирован.");
});

app.MapPost("/api/auth/login", async (Credentials credentials, CancellationToken cancellationToken) =>
{
    if (!ValidCredentials(credentials))
        return Error(400, "Недопустимый формат логина или пароля.");

    Guid? user = await accounts.AuthenticateAsync(credentials, cancellationToken);
    return user is Guid id ? Results.Ok(sessions.Create(id)) : Error(401, "Неверный логин или пароль.");
});

var routes = app.MapGroup("/api/files");
routes.AddEndpointFilter(async (invocation, next) =>
{
    HttpContext context = invocation.HttpContext;
    Guid? user = sessions.Find(context.Request.Headers.Authorization.ToString());
    if (user is not Guid id)
    {
        context.Response.Headers.WWWAuthenticate = "Bearer";
        return Error(401, "Войдите в систему. Возможно, срок действия токена истёк.");
    }

    context.Items[typeof(SessionStore)] = id;
    return await next(invocation);
});

routes.MapGet("", (HttpContext context) => Results.Ok(files.List(User(context))));

routes.MapPost("/content", async (HttpContext context, string? name, CancellationToken cancellationToken) =>
{
    if (!Protocol.IsValidFileName(name))
        return Error(400, "Укажите допустимое имя файла без каталогов.");
    if (!MediaTypeHeaderValue.TryParse(context.Request.ContentType, out var type) ||
        !string.Equals(type.MediaType, Protocol.BinaryContentType, StringComparison.OrdinalIgnoreCase))
        return Error(415, "Тело запроса должно иметь тип application/octet-stream.");

    try
    {
        StoredFile? file = await files.UploadAsync(User(context), name!, context.Request.Body, cancellationToken);
        return file is null ? Error(409, "Файл с таким именем уже существует.") : Results.Json(file, statusCode: 201);
    }
    catch (InvalidDataException exception)
    {
        return Error(400, exception.Message);
    }
    catch (BadHttpRequestException exception) when (exception.StatusCode == StatusCodes.Status413PayloadTooLarge)
    {
        return Error(413, "Превышен допустимый размер файла.");
    }
});

routes.MapGet("/content", (HttpContext context, string? name) =>
{
    if (!Protocol.IsValidFileName(name))
        return Error(400, "Укажите допустимое имя файла без каталогов.");

    FileStream? file = files.Open(User(context), name!);
    return file is null ? Error(404, "Файл не найден.") : Results.File(file, Protocol.BinaryContentType);
});

routes.MapDelete("/content", (HttpContext context, string? name) =>
{
    if (!Protocol.IsValidFileName(name))
        return Error(400, "Укажите допустимое имя файла без каталогов.");

    return files.Delete(User(context), name!) ? Results.NoContent() : Error(404, "Файл не найден.");
});

app.Run();

static bool ValidCredentials(Credentials credentials) =>
    Protocol.IsValidLogin(credentials.Login) && Protocol.IsValidPassword(credentials.Password);

static Guid User(HttpContext context) => (Guid)context.Items[typeof(SessionStore)]!;

static IResult Error(int statusCode, string message) => Results.Problem(statusCode: statusCode, detail: message);
