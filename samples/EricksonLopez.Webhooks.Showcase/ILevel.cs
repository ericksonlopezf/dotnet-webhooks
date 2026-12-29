// Copyright © Erickson Lopez. MIT License.

namespace EricksonLopez.Webhooks.Showcase;

using System.Threading.Tasks;

public interface ILevel
{
    int LevelNumber { get; }
    string Title { get; }
    Task RunAsync();
}
