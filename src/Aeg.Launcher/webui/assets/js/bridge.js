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

  function send(kind, args) {
    var message = {
      protocol: PROTOCOL,
      requestId: makeRequestId(),
      generation: generation,
      kind: kind,
      args: args || {}
    };

    if (webview) {
      try {
        webview.postMessage(JSON.stringify(message));
      } catch (e) {
        /* 发送失败按约定保持安静，不打断向导。 */
      }
      return;
    }

    if (window.AegMock && typeof window.AegMock.handle === 'function') {
      window.AegMock.handle(kind, message.args);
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
    isWebView: function () {
      return !!webview;
    }
  };
}());
