using Aeg.Core;
using Aeg.Core.Install;

namespace Aeg.Launcher;

internal sealed partial class SetupWizardForm
{
    private NodeSelectionControl? _nodeSelection;
    private NodeSelection? _nodePolicy;
    private string ConfigPath => _configPath ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AiEgressGuard", "guard.config.json");

    private void RenderNodes()
    {
        if (_nodeSelection is null || _nodeSelection.IsDisposed)
        {
            var config = GuardConfig.Load(ConfigPath);
            _nodePolicy = NodeSelection.FromConfig(config);
            _nodeSelection = new NodeSelectionControl(config, useCurrent: false);
            _nodeSelection.StateChanged += () => {
                if (IsDisposed || (_builtin ? _builtinStep != BuiltinStep.Nodes : _page != 5)) return;
                _next.Enabled = _nodeSelection.CanConfirm; _back.Enabled = !_nodeSelection.Busy;
            };
        }
        _body.Controls.Add(_nodeSelection);
        _next.Enabled = _nodeSelection.CanConfirm; _back.Enabled = !_nodeSelection.Busy;
    }
    private bool SaveNodes()
    {
        try {
            var selection = _nodeSelection!.Selection();
            var config = GuardConfig.Load(ConfigPath);
            void SaveDraft() => GuardConfigStore.SetSelectedNodes(config, new(selection.Pinned, selection.Candidates, selection.Asns, selection.Countries.Single()), selection.Rule, selection.Source, selection.Failover);
            if (_builtin)
            {
                var result = BuiltinSetup.SaveSelection(config, _nodePolicy!, SaveDraft,
                    () => NodeReselection.Run(config, selection, DataDir, new RealFinalizeRuntime(config), expected: _nodePolicy));
                if (!result.Ok) { MessageBox.Show(result.Detail); return false; }
                _nodePolicy = selection;
            }
            else SaveDraft();
            return true;
        } catch (Exception ex) { MessageBox.Show("保存失败：" + ex.Message); return false; }
    }
}
