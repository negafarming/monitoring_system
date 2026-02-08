using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.AspNetCore.SignalR;
using System;

namespace SecurityMonitoringService
{
    public class Startup
    {
        public Startup(IConfiguration configuration)
        {
            Configuration = configuration;
        }

        public IConfiguration Configuration { get; }

        // This method gets called by the runtime. Use this method to add services to the container.
        public void ConfigureServices(IServiceCollection services)
        {
            // Add CORS
            services.AddCors(options =>
            {
                options.AddPolicy("AllowAll", builder =>
                {
                    builder.AllowAnyOrigin()
                           .AllowAnyMethod()
                           .AllowAnyHeader();
                });
            });

            // Add Controllers
            services.AddControllers()
                .AddNewtonsoftJson(options =>
                {
                    options.SerializerSettings.ReferenceLoopHandling = Newtonsoft.Json.ReferenceLoopHandling.Ignore;
                    options.SerializerSettings.NullValueHandling = Newtonsoft.Json.NullValueHandling.Ignore;
                });

            // Add SignalR
            services.AddSignalR(options =>
            {
                options.EnableDetailedErrors = true;
                options.MaximumReceiveMessageSize = 102400; // 100KB
            });

            // Add Response Compression
            services.AddResponseCompression();

            // Add Memory Cache
            services.AddMemoryCache();

            // Add Application Insights (optional)
            services.AddApplicationInsightsTelemetry();

            // Add Health Checks
            services.AddHealthChecks()
                .AddSqlServer(
                    Configuration.GetConnectionString("DefaultConnection"),
                    name: "sql-server",
                    tags: new[] { "db", "sql", "sqlserver" }
                );

            // Register services
            services.AddSingleton<AttackReportGenerator>();
            
            // Add Swagger for API documentation
            services.AddSwaggerGen(c =>
            {
                c.SwaggerDoc("v1", new Microsoft.OpenApi.Models.OpenApiInfo
                {
                    Title = "Security Monitoring API",
                    Version = "v1",
                    Description = "Real-time security monitoring and attack detection API",
                    Contact = new Microsoft.OpenApi.Models.OpenApiContact
                    {
                        Name = "Security Team",
                        Email = "security@monitoring.local"
                    }
                });
            });
        }

        // This method gets called by the runtime. Use this method to configure the HTTP request pipeline.
        public void Configure(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (env.IsDevelopment())
            {
                app.UseDeveloperExceptionPage();
            }
            else
            {
                app.UseExceptionHandler("/Error");
                // The default HSTS value is 30 days. You may want to change this for production scenarios.
                app.UseHsts();
            }

            // Enable HTTPS redirect (disable for development if needed)
            // app.UseHttpsRedirection();

            // Enable Response Compression
            app.UseResponseCompression();

            // Serve static files (for dashboard)
            app.UseStaticFiles();

            // Enable routing
            app.UseRouting();

            // Enable CORS
            app.UseCors("AllowAll");

            // Enable authentication/authorization if needed
            // app.UseAuthentication();
            // app.UseAuthorization();

            // Configure endpoints
            app.UseEndpoints(endpoints =>
            {
                // API Controllers
                endpoints.MapControllers();

                // SignalR Hub
                endpoints.MapHub<SecurityHub>("/securityHub");

                // Health checks
                endpoints.MapHealthChecks("/health");

                // Default route to dashboard
                endpoints.MapFallbackToFile("SecurityDashboard.html");
            });

            // Enable Swagger
            app.UseSwagger();
            app.UseSwaggerUI(c =>
            {
                c.SwaggerEndpoint("/swagger/v1/swagger.json", "Security Monitoring API V1");
                c.RoutePrefix = "api/docs";
            });
        }
    }

    // Program.cs
    public class Program
    {
        public static void Main(string[] args)
        {
            CreateHostBuilder(args).Build().Run();
        }

        public static IHostBuilder CreateHostBuilder(string[] args) =>
            Host.CreateDefaultBuilder(args)
                .ConfigureWebHostDefaults(webBuilder =>
                {
                    webBuilder.UseStartup<Startup>();
                    webBuilder.UseUrls("http://0.0.0.0:5000", "http://0.0.0.0:5001");
                })
                .ConfigureServices((hostContext, services) =>
                {
                    // Add the monitoring service as a background service
                    services.AddHostedService<SecurityMonitoringBackgroundService>();
                });
    }

    // Background Service to run monitoring
    public class SecurityMonitoringBackgroundService : BackgroundService
    {
        private readonly IServiceProvider _serviceProvider;
        private readonly IHubContext<SecurityHub> _hubContext;

        public SecurityMonitoringBackgroundService(
            IServiceProvider serviceProvider,
            IHubContext<SecurityHub> hubContext)
        {
            _serviceProvider = serviceProvider;
            _hubContext = hubContext;
        }

        protected override async Task ExecuteAsync(CancellationToken stoppingToken)
        {
            // This will run the security monitoring in the background
            // and send real-time updates to connected clients via SignalR
            
            await Task.Delay(1000, stoppingToken); // Initial delay
            
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    // Get latest statistics
                    var stats = GetCurrentStatistics();
                    
                    // Broadcast to all connected clients
                    await _hubContext.Clients.All.SendAsync("UpdateStatistics", stats, stoppingToken);
                    
                    // Wait before next update
                    await Task.Delay(5000, stoppingToken); // Update every 5 seconds
                }
                catch (Exception ex)
                {
                    // Log error
                    Console.WriteLine($"Background service error: {ex.Message}");
                }
            }
        }

        private object GetCurrentStatistics()
        {
            // Get statistics from database
            // This is a simplified version - full implementation in SecurityHub.cs
            return new
            {
                TotalAttacks = 0,
                CriticalAttacks = 0,
                BlockedAttacks = 0,
                UniqueIPs = 0,
                LastUpdated = DateTime.UtcNow
            };
        }
    }
}
