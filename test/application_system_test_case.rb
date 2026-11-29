require "test_helper"
require "capybara/selenium/driver"

# Capybara 3.40.0 resets Chrome sessions with Storage.clearDataForOrigin and
# origin "*", which Chrome 158+ rejects ("* is not a valid URL"), failing every
# system test in teardown. Clear cookies with Network.clearBrowserCookies instead,
# the same fallback Capybara uses in ChromeDriver#delete_all_cookies. The app keeps
# no state in localStorage or sessionStorage. Remove once Capybara ships a fix.
module ChromeStorageResetFix
  private

  def execute_cdp(cmd, params = {})
    if cmd == "Storage.clearDataForOrigin" && params[:origin] == "*"
      super("Network.clearBrowserCookies")
    else
      super
    end
  end
end
Capybara::Selenium::Driver::ChromeDriver.prepend(ChromeStorageResetFix)

class ApplicationSystemTestCase < ActionDispatch::SystemTestCase
  driven_by :selenium, using: :headless_chrome, screen_size: [ 1400, 1400 ]
end
