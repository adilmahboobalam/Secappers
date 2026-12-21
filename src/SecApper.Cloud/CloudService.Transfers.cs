using System.Net;

namespace SecApper.Cloud;

// Pausing and resuming transfers (FR-FIL-06). Files move in 4 MB pieces: pausing holds every running
// upload and download before its next piece, and a lost connection is retried piece by piece, so
// a transfer never starts again from the beginning.
public sealed partial class CloudService
{
    private volatile TaskCompletionSource? _pausedGate;

    /// <summary>Waits between retries of one piece; tests shorten it.</summary>
    public static TimeSpan[] RetryDelays { get; set; } =
        [TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(4), TimeSpan.FromSeconds(8), TimeSpan.FromSeconds(15),
         TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30)];

    public bool TransfersPaused => _pausedGate is not null;

    /// <summary>Raised with true when transfers pause and false when they resume.</summary>
    public event Action<bool>? TransfersPausedChanged;

    public void PauseTransfers()
    {
        if (Interlocked.CompareExchange(ref _pausedGate, new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously), null) is null)
            TransfersPausedChanged?.Invoke(true);
    }

    public void ResumeTransfers()
    {
        var gate = Interlocked.Exchange(ref _pausedGate, null);
        if (gate is null) return;
        gate.TrySetResult();
        TransfersPausedChanged?.Invoke(false);
    }

    private async Task<T> PieceAsync<T>(Func<Task<T>> piece, CancellationToken ct)
    {
        for (int attempt = 0; ; attempt++)
        {
            while (_pausedGate is { } gate) await gate.Task.WaitAsync(ct);
            try
            {
                return await piece();
            }
            catch (Exception ex) when (Retriable(ex, ct) && attempt < RetryDelays.Length)
            {
                await Task.Delay(RetryDelays[attempt], ct);
            }
        }
    }

    private Task PieceAsync(Func<Task> piece, CancellationToken ct) =>
        PieceAsync(async () => { await piece(); return true; }, ct);

    private static bool Retriable(Exception ex, CancellationToken ct) => ex switch
    {
        HttpRequestException => true,
        TaskCanceledException when !ct.IsCancellationRequested => true, // a timeout, not the caller
        IOException => true,
        CloudApiException api => (int)api.Status >= 500 || api.Status == HttpStatusCode.TooManyRequests,
        _ => false,
    };
}
