namespace Aeg.Core.Accounts;

public sealed class AccountRecovery(AccountTransaction transaction)
{
    public Task<AccountSwitchResult> RecoverAsync() => transaction.RecoverAsync();
}
