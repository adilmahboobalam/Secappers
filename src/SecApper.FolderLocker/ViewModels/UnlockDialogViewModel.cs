namespace SecApper.FolderLocker.ViewModels;

public class UnlockDialogViewModel : ViewModelBase
{
    private string _folderName = string.Empty;
    private string _folderPath = string.Empty;
    private string _password = string.Empty;
    private bool _showPassword;
    private string? _errorMessage;

    public string FolderName
    {
        get => _folderName;
        set => SetProperty(ref _folderName, value);
    }

    public string FolderPath
    {
        get => _folderPath;
        set => SetProperty(ref _folderPath, value);
    }

    public string Password
    {
        get => _password;
        set => SetProperty(ref _password, value);
    }

    public bool ShowPassword
    {
        get => _showPassword;
        set => SetProperty(ref _showPassword, value);
    }

    public string? ErrorMessage
    {
        get => _errorMessage;
        set => SetProperty(ref _errorMessage, value);
    }
}
