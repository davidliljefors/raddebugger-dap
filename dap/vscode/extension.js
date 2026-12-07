const vscode = require("vscode");
const fs = require("fs");
const path = require("path");

class AdapterFactory {
  createDebugAdapterDescriptor(session) {
    const configured = vscode.workspace.getConfiguration("raddbg").get("adapterPath");
    const exe = configured || session.configuration.adapterPath ||
      path.join(__dirname, "..", "..", "build", "raddbg-dapd.exe");
    if (!fs.existsSync(exe)) {
      throw new Error(`raddbg-dapd.exe not found at ${exe}. Build it with "build raddbg_dapd release" or set raddbg.adapterPath.`);
    }
    return new vscode.DebugAdapterExecutable(exe, ["--dap"]);
  }
}

function activate(context) {
  context.subscriptions.push(vscode.debug.registerDebugAdapterDescriptorFactory("raddbg", new AdapterFactory()));
}

function deactivate() {}

module.exports = { activate, deactivate };
