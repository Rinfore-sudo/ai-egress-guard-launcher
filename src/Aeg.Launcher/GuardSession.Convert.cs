using Aeg.Core;
using Aeg.Core.Checks;
using Aeg.Core.Clash;
using Aeg.Core.Install;
using Aeg.Core.WebUi;

namespace Aeg.Launcher;

internal sealed partial class GuardSession
{
    /// <summary>
    /// W46 B2: switch a Verge-mode install to the bundled core. Reuses two tested flows: the Verge half of
    /// uninstalling (script back, Aegis's selections removed, Verge restarted) and the bundled-core setup
    /// wizard. The firewall and name rules stay in place throughout, so Claude can only be offline until the
    /// wizard sets protection up again; the dedicated browser and its login are not touched.
    /// </summary>
    public async Task ConvertToBuiltinAsync()
    {
        if (_config.Clash.Mode == "builtin") { _ui.ShowInfo("现在已经在用自带内核了。"); return; }
        if (Aeg.Core.Accounts.AccountTransaction.BlocksRelease(out _) || _accountSwitching) { _ui.ShowInfo("账号切换还没完成，请稍后再试。"); return; }
        if (!_ui.Confirm(BuiltinConversion.ConfirmText, new GuardPrompt("改用自带内核？", OkText: "开始", CancelText: "取消"))) return;
        if (!BeginBusy("正在准备改用自带内核…")) return;
        var dataDir = AuditLog.UserDataDir();
        var stage = ConversionStage.Checking;
        string? next = null;
        var renamed = false;
        try
        {
            // 1. Read the lines first; without them there is nothing to set up, so nothing is changed.
            var verge = await Task.Run(() => VergeNodeImport.Read());
            if (verge.Status != VergeImportStatus.Ok || verge.Snapshot is null)
            { _ui.ShowInfo("没能从 Clash Verge 读出线路，所以没有开始：" + UiText.Inline(verge.Message)); return; }
            var aeg = ToolPaths.AegCli;
            if (aeg is null) { _ui.ShowInfo("找不到 aeg.exe，所以没有开始。请重新安装 Aegis 后再试。"); return; }
            var capture = await Task.Run(() => Uninstaller.Capture(dataDir, _config));
            if (capture.ManifestError is { } manifestError) { _ui.ShowInfo("没有开始：" + manifestError); return; }
            var plan = Uninstaller.Plan(capture);

            // 2. Remember what carries over, before anything changes.
            var carry = ConversionCarry.From(_config);
            carry.Write(dataDir);
            try { _audit.Write("convert_builtin", new { step = "start" }); } catch { }

            // 3. Stop watching Verge: its Aegis parts are about to go away on purpose.
            SetBusyText("正在把 Clash Verge 恢复成原来的样子…");
            _monitorTimer.Change(Timeout.Infinite, Timeout.Infinite); MonitorEnabled = false;
            _controller.StopMonitoring();
            _controller.StopTrafficWatch();

            stage = ConversionStage.RestoringVerge;
            var executor = new UninstallExecutor(_config, plan, dataDir, AppContext.BaseDirectory, aeg, _ => { });
            var changed = false;
            foreach (var step in plan.Steps.Where(s => BuiltinConversion.VergeSteps.Contains(s.Id)))
            {
                if (step.SkipReason is not null) { Log(step.Description + "：" + step.SkipReason); continue; }
                if (step.Id == "restart" && !changed) continue;
                var result = await Task.Run(() => executor.Execute(step));
                if (result.Status is UninstallStatus.Failed or UninstallStatus.Cancelled) throw new IOException(step.Description + "没有完成：" + result.Detail);
                changed |= result.Changed;
                Log(result.Detail);
            }
            var remainingScan = await Task.Run(() => Aeg.Core.Clash.VergeRemnantCleaner.Scan());
            if (remainingScan.HasRemnant)
                Log("提示：Clash Verge 中仍有部分残留配置未完全清除，可稍后用「清理旧 Clash Verge 残留」再处理。");
            carry = carry with { VergeRestored = !remainingScan.HasRemnant };
            carry.Write(dataDir);

            // 4. From here the switch continues in the setup wizard, even after a failure.
            stage = ConversionStage.SettingUpBuiltin;
            SetBusyText("正在准备自带内核的设置…");
            var oldPath = _config.Path;
            var newPath = Path.Combine(dataDir, "guard.config.json");
            var backup = BuiltinConversion.BackupName(oldPath, DateTime.Now);
            File.Move(oldPath, backup);
            renamed = true;
            carry = carry with { BackupPath = backup };
            carry.Write(dataDir);
            if (File.Exists(newPath)) File.Move(newPath, BuiltinConversion.BackupName(newPath, DateTime.Now.AddSeconds(1)));
            next = newPath;
            await Task.Run(() =>
            {
                var draft = BuiltinSetup.CreateDraft(newPath, dataDir);
                carry.ApplyTo(draft);
                BuiltinSetup.Save(draft);
                var imported = BuiltinSetup.ImportDraftSubscription(draft, dataDir, verge.Snapshot.Nodes, verge.Snapshot.SubscriptionUrl);
                if (!imported.Ok) Log("线路还没有存好，到设置向导里重新读取一次就行：" + imported.Message);
            });
            try { _audit.Write("convert_builtin", new { step = "wizard" }); } catch { }
            Log("Clash Verge 已恢复原样。接下来在设置向导里选好线路、开启保护，就完成了。");
        }
        catch (Exception ex)
        {
            try { _audit.Write("convert_builtin", new { step = "failed", stage = stage.ToString() }); } catch { }
            var recovery = BuiltinConversion.OnFailure(stage);
            // The old configuration is still in place: Verge mode is the place to go back to.
            if (recovery == ConversionRecovery.ContinueInWizard && !renamed) recovery = ConversionRecovery.PutAegisBackIntoVerge;
            switch (recovery)
            {
                case ConversionRecovery.NothingChanged:
                    ConversionCarry.Delete(dataDir);
                    _ui.ShowInfo("没有开始改用自带内核：" + ex.Message);
                    break;
                case ConversionRecovery.PutAegisBackIntoVerge:
                    // Put Aegis's script back so Verge mode protects again; the firewall rules never left.
                    var back = await Task.Run(() => Remediation.Apply(RemedyKind.Reprovision, _config, _audit, overwriteTamperedScript: true));
                    ConversionCarry.Delete(dataDir);
                    _controller.StartTrafficWatch();
                    _ui.ShowInfo("没能把 Clash Verge 恢复原样，已经改回原来的方式（Clash Verge 模式）：" + ex.Message
                        + (back.Ok ? "" : "\n\n恢复 Aegis 的 Clash 设置也没成功，请点「一键修复」。"));
                    break;
                default:
                    next ??= Path.Combine(dataDir, "guard.config.json");
                    _ui.ShowInfo("准备设置向导时出了问题：" + ex.Message + "\n\nClaude 会保持断网。重新打开 Aegis 会接着进入设置向导；也可以在开始菜单运行「Aegis 恢复网络」。");
                    break;
            }
        }
        finally { EndBusy(); }
        if (next is not null)
        {
            Program.RestartIntoWizard = next;
            RequestExit();
        }
        else await CheckAsync(true);
    }

    private static string FormatVergeRemnantWarning(Aeg.Core.Clash.VergeRemnantScan scan)
        => $"当前处于自带内核模式，但 Clash Verge 目录仍残留旧版 Aegis 配置（{scan.Summary}），可能覆盖你在 Clash Verge 中的规则模式路由。建议点击「清理旧 Clash Verge 残留」安全备份并还原；Aegis 与 Clash Verge 各用独立配置文件，不会关闭 Clash Verge。";

    /// <summary>扫描 Clash Verge 是否残留旧版 Aegis 托管脚本或选中记录，更新首页提示。</summary>
    internal void RefreshVergeRemnantWarning()
    {
        if (_config.Clash.Mode != "builtin")
        {
            lock (_sync) _vergeRemnantWarning = null;
            return;
        }
        var scan = Aeg.Core.Clash.VergeRemnantCleaner.Scan();
        var next = scan.HasRemnant ? FormatVergeRemnantWarning(scan) : null;
        var changed = false;
        lock (_sync)
        {
            if (!string.Equals(_vergeRemnantWarning, next, StringComparison.Ordinal))
            {
                _vergeRemnantWarning = next;
                changed = true;
            }
        }
        if (changed) Publish();
    }

    /// <summary>在自带内核模式下安全备份并清理旧版 Aegis 遗留在 Clash Verge 中的托管脚本与 AEG-* 选中项。</summary>
    public async Task CleanVergeRemnantAsync()
    {
        if (_config.Clash.Mode != "builtin")
        {
            Log("当前为 Clash Verge 模式，Clash Verge 正在受 Aegis 托管，不能按残留脚本清理。");
            return;
        }
        if (!BeginBusy("正在清理旧版 Clash Verge 残留配置…")) return;
        try
        {
            var dataDir = AuditLog.UserDataDir();
            var result = await Task.Run(() => Aeg.Core.Clash.VergeRemnantCleaner.Clean(dataDir));
            lock (_sync)
                _vergeRemnantWarning = result.Remaining.HasRemnant ? FormatVergeRemnantWarning(result.Remaining) : null;
            Log(result.Detail);
            try
            {
                _audit.Write("verge_remnant_clean", new
                {
                    ok = result.Ok,
                    changed = result.Changed,
                    scripts = result.RestoredScripts.Count,
                    selections = result.RemovedSelectionsCount
                });
            }
            catch { }
        }
        finally
        {
            EndBusy();
        }
    }
}
