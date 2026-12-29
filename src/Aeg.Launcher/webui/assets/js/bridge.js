(function () {
  'use strict';

  var PROTOCOL = 1;
  var ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
  var generation = 0;
  var started = false;
  var webview = window.chrome && window.chrome.webview ? window.chrome.webview : null;

  function makeRequestId() {
    var id = '';
    var i;
    if (window.crypto && typeof window.crypto.getRandomValues === 'function') {
      var values = new Uint32Array(16);
      window.crypto.getRandomValues(values);
      for (i = 0; i < 16; i += 1) {
        id += ALPHABET.charAt(values[i] % ALPHABET.length);
      }
    } else {
      for (i = 0; i < 16; i += 1) {
        id += ALPHABET.charAt(Math.floor(Math.random() * ALPHABET.length));
      }
    }
    return id;
  }

  function isCodeRequestId(id) {
    return typeof id === 'string' && id.indexOf('code-') === 0;
  }

  function isCodeConfigRequestId(id) {
    return typeof id === 'string' && id.indexOf('config-') === 0;
  }

  function isCodeEnvironmentRequestId(id) {
    return typeof id === 'string' && id.indexOf('code-env-') === 0;
  }

  function isHostHygieneRequestId(id) {
    return typeof id === 'string' && id.indexOf('hygiene-') === 0;
  }

  function send(kind, args) {
    var localCode = kind === 'getCodeSessions' || kind === 'getCodeTranscript' || kind === 'launchCodeProject';
    var localConfig = kind === 'getCodeConfig' || kind === 'saveCodePreset'
      || kind === 'applyCodePreset' || kind === 'restoreCodePreset' || kind === 'setCodeConfigItem';
    var localEnvironment = kind === 'getCodeEnvironment' || kind === 'clearCodeEnvironment' || kind === 'restoreCodeEnvironment';
    var localHygiene = kind === 'getHostHygiene' || kind === 'clearHostProxyRemnant' || kind === 'restoreHostProxyRemnant';
    var prefix = localCode ? 'code-' : localConfig ? 'config-' : localEnvironment ? 'code-env-' : localHygiene ? 'hygiene-' : '';
    if (prefix && !webview) return;
    var message = {
      protocol: PROTOCOL,
      requestId: prefix + makeRequestId(),
      generation: generation,
      kind: kind,
      args: args || {}
    };

    if (webview) {
      try {
        webview.postMessage(JSON.stringify(message));
        return message.requestId;
      } catch (e) {
        /* 发送失败按约定保持安静，不打断向导。 */
      }
      return;
    }

    if (window.AegMock && typeof window.AegMock.handle === 'function') {
      window.AegMock.handle(kind, message.args);
      return message.requestId;
    }
  }

  function dispatch(raw) {
    var message = raw;
    if (typeof raw === 'string') {
      try {
        message = JSON.parse(raw);
      } catch (e) {
        return;
      }
    }
    if (!message || typeof message !== 'object') {
      return;
    }

    if (message.type === 'wizard') {
      if (typeof message.generation === 'number' && isFinite(message.generation)) {
        generation = message.generation;
      }
      if (message.view && window.AegWizard && typeof window.AegWizard.render === 'function') {
        window.AegWizard.render(message.view);
      }
      return;
    }

    if (message.type === 'main') {
      if (typeof message.generation === 'number' && isFinite(message.generation)) {
        generation = message.generation;
      }
      if (message.view && window.AegMain && typeof window.AegMain.render === 'function') {
        window.AegMain.render(message.view);
      }
      return;
    }

    if (message.type === 'usage') {
      if (window.AegMain && typeof window.AegMain.renderUsage === 'function') {
        window.AegMain.renderUsage(message.usage);
      }
      return;
    }

    // 环境操作前缀属于 code- 命名空间，先匹配专用路由。
    if (message.type === 'codeEnvironment'
        || (message.type === 'reply' && message.reply && isCodeEnvironmentRequestId(message.reply.requestId))) {
      if (window.AegMain && typeof window.AegMain.receiveCodeEnvironmentMessage === 'function') {
        window.AegMain.receiveCodeEnvironmentMessage(message);
      }
      return;
    }

    if (message.type === 'hostHygiene'
        || (message.type === 'reply' && message.reply && isHostHygieneRequestId(message.reply.requestId))) {
      if (window.AegMain && typeof window.AegMain.receiveHostHygieneMessage === 'function') {
        window.AegMain.receiveHostHygieneMessage(message);
      }
      return;
    }

    // 会话回执单独路由，离开面板后也不交给旧的账号/线路回执处理器。
    if (message.type === 'codeSessions' || message.type === 'codeTranscript'
        || (message.type === 'reply' && message.reply && isCodeRequestId(message.reply.requestId))) {
      if (window.AegMain && typeof window.AegMain.receiveCodeSessionMessage === 'function') {
        window.AegMain.receiveCodeSessionMessage(message);
      }
      return;
    }

    if (message.type === 'codeConfig'
        || (message.type === 'reply' && message.reply && isCodeConfigRequestId(message.reply.requestId))) {
      if (window.AegMain && typeof window.AegMain.receiveCodeConfigMessage === 'function') {
        window.AegMain.receiveCodeConfigMessage(message);
      }
      return;
    }

    if (message.type === 'reply') {
      var reply = message.reply;
      if (reply && reply.ok === false && typeof reply.message === 'string' && reply.message
          && window.AegWizard && typeof window.AegWizard.showNotice === 'function') {
        window.AegWizard.showNotice(reply.message);
      }
    }
  }

  function start() {
    if (started) {
      return;
    }
    started = true;

    if (webview) {
      webview.addEventListener('message', function (event) {
        dispatch(event.data);
      });
    } else if (window.AegMock && typeof window.AegMock.start === 'function') {
      window.AegMock.start(dispatch);
    }

    send('getSnapshot', {});
  }

  window.AegBridge = {
    send: send,
    start: start,
    receive: dispatch,
    isLocalPanelRequestId: function (id) { return isCodeRequestId(id) || isCodeConfigRequestId(id) || isCodeEnvironmentRequestId(id) || isHostHygieneRequestId(id); },
    isWebView: function () {
      return !!webview;
    }
  };
}());
