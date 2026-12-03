namespace Aeg.Core.WebUi;

// The installed page owns the banner, its two buttons and their existing commands.
// Share that same DOM node between Home and Accounts without changing page assets.
public static class MainTimeZoneBanner
{
    public const string Script = """
        (() => {
          const main = window.AegMain;
          if (!main || main.sharedTimeZoneBanner) return;
          main.sharedTimeZoneBanner = true;
          const render = main.render;
          main.render = function(view) {
            render.call(this, view);
            const banner = document.getElementById('tz-banner');
            const home = document.getElementById('home-view');
            if (!banner || !home || !home.parentNode) return;
            if (banner.parentNode === home) home.parentNode.insertBefore(banner, home);
            const tz = view.timeZone;
            if (tz && tz.state === 'ask' && tz.prompt) {
              document.getElementById('tz-banner-text').textContent = tz.prompt;
              document.getElementById('tz-accept').textContent = tz.acceptLabel;
              document.getElementById('tz-decline').textContent = tz.declineLabel;
            }
            if (typeof main.syncSharedBanners === 'function') main.syncSharedBanners();
          };
        })();
        """;
}
