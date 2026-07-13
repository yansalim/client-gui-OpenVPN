using System.Collections.ObjectModel;

namespace ConectorVPN.App;

/// <summary>
/// ObservableCollection com capacidade máxima — usado pelo log da janela
/// principal (mesmo limite de 2000 linhas das versões Linux/macOS).
/// </summary>
public sealed class ObservableRingBuffer<T>(int capacity) : ObservableCollection<T>
{
    public new void Add(T item)
    {
        base.InsertItem(Count, item);
        while (Count > capacity) base.RemoveItem(0);
    }
}
