using ClamAvPortable.Tests;
UnitTests.Register();
PgpTests.Register();
IntegrationTests.Register();
var engine = Environment.GetEnvironmentVariable("CLAMAV_ENGINE_DIR");
return await T.RunAll(!string.IsNullOrEmpty(engine) && Directory.Exists(engine));
