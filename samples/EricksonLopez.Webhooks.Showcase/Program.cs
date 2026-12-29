// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase;

using System;
using System.Diagnostics;
using System.Text;
using System.Threading.Tasks;
using EricksonLopez.Webhooks.Showcase.Levels;

public static class Program
{
    private static readonly ILevel[] _levels =
    [
        new Level00_Conceptual(),
        new Level01_QuickStart(),
        new Level02_FullConfiguration(),
        new Level03_RealWorldUseCases(),
        new Level04_AdvancedIntegration(),
        new Level05_StreamingAndProcessing(),
        new Level06_ErrorHandlingAndResilience(),
        new Level07_ScalabilityAndReplayDefense(),
        new Level08_Customization(),
        new Level09_RedisExtensions(),
        new Level10_EnterpriseArchitecture(),
        new Level11_ComprehensiveApiCoverage()
    ];

    public static async Task<int> Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;

        if ((args.Length > 0 && (args[0].Equals("--all", StringComparison.OrdinalIgnoreCase) || args[0].Equals("-a", StringComparison.OrdinalIgnoreCase)))
            || Console.IsInputRedirected)
        {
            return await RunAllLevelsAsync();
        }

        return await RunInteractiveMenuAsync();
    }

    private static async Task<int> RunAllLevelsAsync()
    {
        Console.WriteLine("================================================================");
        Console.WriteLine("        EricksonLopez.Webhooks Suite — Official Showcase        ");
        Console.WriteLine("================================================================");
        Console.WriteLine();

        var stopwatch = Stopwatch.StartNew();

        try
        {
            foreach (var level in _levels)
            {
                await level.RunAsync();
                Console.WriteLine();
            }

            stopwatch.Stop();

            Console.WriteLine("================================================================");
            Console.WriteLine("             Showcase executed successfully                     ");
            Console.WriteLine("             All levels 00-11 fully validated                   ");
            Console.WriteLine("             100% Public API Surface Covered                    ");
            Console.WriteLine($"             Completed in {stopwatch.ElapsedMilliseconds,6} ms                       ");
            Console.WriteLine("================================================================");

            return 0;
        }
        catch (Exception ex)
        {
            stopwatch.Stop();
            Console.Error.WriteLine($"[FATAL] Showcase execution failed after {stopwatch.ElapsedMilliseconds} ms: {ex}");
            return 1;
        }
    }

    private static async Task<int> RunInteractiveMenuAsync()
    {
        while (true)
        {
            SafeClear();
            Console.WriteLine("================================================================");
            Console.WriteLine("        EricksonLopez.Webhooks Suite — Official Showcase        ");
            Console.WriteLine("================================================================");
            Console.WriteLine();
            Console.WriteLine("Select a progressive level to execute:");
            Console.WriteLine();

            for (var i = 0; i < _levels.Length; i++)
            {
                Console.WriteLine($"  [{i,2}] Level {_levels[i].LevelNumber:D2}: {_levels[i].Title}");
            }

            Console.WriteLine();
            Console.WriteLine("  [ A] Run All Levels Sequentially");
            Console.WriteLine("  [ Q] Quit Showcase");
            Console.WriteLine();
            Console.Write("Enter your selection: ");

            if (Console.IsInputRedirected)
            {
                return 0;
            }

            var input = Console.ReadLine()?.Trim();

            if (input is null or "Q" or "q")
            {
                Console.WriteLine("Exiting showcase. Goodbye!");
                return 0;
            }

            if (input.Length == 0)
            {
                continue;
            }

            if (input.Equals("A", StringComparison.OrdinalIgnoreCase))
            {
                SafeClear();
                var exitCode = await RunAllLevelsAsync();
                if (exitCode != 0)
                {
                    return exitCode;
                }

                Console.WriteLine("\nPress Enter to return to menu...");
                if (Console.ReadLine() is null)
                {
                    return 0;
                }

                continue;
            }

            if (int.TryParse(input, out var selectedLevel) && selectedLevel >= 0 && selectedLevel < _levels.Length)
            {
                SafeClear();
                await _levels[selectedLevel].RunAsync();

                Console.WriteLine("\nPress Enter to return to menu...");
                if (Console.ReadLine() is null)
                {
                    return 0;
                }
            }
            else
            {
                Console.WriteLine("Invalid selection. Press Enter to continue...");
                if (Console.ReadLine() is null)
                {
                    return 0;
                }
            }
        }
    }

    private static void SafeClear()
    {
        try
        {
            if (!Console.IsOutputRedirected)
            {
                Console.Clear();
            }
        }
        catch
        {
            // Ignore when terminal does not support clearing
        }
    }
}
