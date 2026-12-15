/*
 *      Copyright (C) 2019 - 2021 flubshi
 *      https://github.com/flubshi
 *
 *  This Program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2, or (at your option)
 *  any later version.
 *
 *  This Program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with XBMC; see the file COPYING.  If not, write to
 *  the Free Software Foundation, 675 Mass Ave, Cambridge, MA 02139, USA.
 *  http://www.gnu.org/copyleft/gpl.html
 *
 */

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef VC_EXTRA_LEAN
#define VC_EXTRA_LEAN
#endif
#include <winsock2.h>
#endif

#include "Base64.h"
#include "MDNS.h"
#include "Utils.h"
#include "WaipuData.h"
#include "kodi/General.h"
#include "kodi/tools/StringUtils.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <ctime>
#include <functional>
#include <future>
#include <regex>
#include <set>
#include <thread>

#include <kodi/gui/dialogs/OK.h>
#include <kodi/gui/dialogs/Progress.h>
#include <kodi/gui/dialogs/YesNo.h>
#include <nlohmann/json.hpp>

#ifdef GetObject
#undef GetObject
#endif

namespace
{
// Safe JSON accessors for API responses. Unlike json::value() they do not throw on null or
// mismatching types, and unlike the const operator[] they are defined for missing keys.

// Returns obj[key] as T, or defaultValue if obj is not an object or key is missing or mistyped.
template<typename T>
T JsonValue(const nlohmann::json& obj, const char* key, const T& defaultValue)
{
  if (!obj.is_object())
    return defaultValue;

  const auto it = obj.find(key);
  if (it == obj.end())
    return defaultValue;

  try
  {
    return it->get<T>();
  }
  catch (const nlohmann::json::type_error&)
  {
    return defaultValue;
  }
}

// Returns obj[key], or a null value if obj is not an object or key is missing.
const nlohmann::json& JsonChild(const nlohmann::json& obj, const char* key)
{
  static const nlohmann::json null;
  if (!obj.is_object())
    return null;

  const auto it = obj.find(key);
  return it != obj.end() ? *it : null;
}
} // namespace

std::mutex WaipuData::mutex;

// BEGIN CURL helpers from zattoo addon:
std::string WaipuData::HttpGet(const std::string& url,
                               const std::map<std::string, std::string>& headers,
                               bool ignoreStatusCode)
{
  return HttpRequest("GET", url, "", headers, ignoreStatusCode);
}

std::string WaipuData::HttpDelete(const std::string& url,
                                  const std::string& postData,
                                  const std::map<std::string, std::string>& headers,
                                  bool ignoreStatusCode)
{
  return HttpRequest("DELETE", url, postData, headers, ignoreStatusCode);
}

std::string WaipuData::HttpPost(const std::string& url,
                                const std::string& postData,
                                const std::map<std::string, std::string>& headers,
                                bool ignoreStatusCode)
{
  return HttpRequest("POST", url, postData, headers, ignoreStatusCode);
}

std::string WaipuData::HttpRequest(const std::string& action,
                                   const std::string& url,
                                   const std::string& postData,
                                   const std::map<std::string, std::string>& headers,
                                   bool ignoreStatusCode)
{
  Curl curl;
  int statusCode;

  for (auto const& header : headers)
  {
    curl.AddHeader(header.first, header.second);
  }

  curl.AddHeader("Authorization", "Bearer " + GetAccessToken());

  curl.AddHeader("User-Agent", WAIPU_USER_AGENT);
  kodi::Log(ADDON_LOG_DEBUG, "HTTP User-Agent: %s.", WAIPU_USER_AGENT.c_str());

  return HttpRequestToCurl(curl, action, url, postData, statusCode, ignoreStatusCode);
}

std::string WaipuData::HttpRequestToCurl(Curl& curl,
                                         const std::string& action,
                                         const std::string& url,
                                         const std::string& postData,
                                         int& statusCode,
                                         bool ignoreStatusCode)
{
  kodi::Log(ADDON_LOG_DEBUG, "Http-Request: %s %s.", action.c_str(), url.c_str());
  std::string content;
  if (action == "POST")
  {
    content = curl.Post(url, postData, statusCode);
  }
  else if (action == "DELETE")
  {
    content = curl.Delete(url, postData, statusCode);
  }
  else if (action == "PUT")
  {
    content = curl.Put(url, postData, statusCode);
  }
  else
  {
    content = curl.Get(url, statusCode);
  }
  if (ignoreStatusCode || (statusCode >= 200 && statusCode < 300))
    return content;

  kodi::Log(ADDON_LOG_ERROR, "[Http-GET-Request] error. status: %i, body: %s", statusCode,
            content.c_str());
  return "";
}
// END CURL helpers from zattoo addon

// returns true if m_apiToken contains valid session
bool WaipuData::IsConnected()
{
  return m_login_status == WAIPU_LOGIN_STATUS::OK;
}

WAIPU_LOGIN_STATUS WaipuData::Login()
{
  kodi::Log(ADDON_LOG_DEBUG, "[token] current time %i", std::time(0));
  kodi::Log(ADDON_LOG_DEBUG, "[token] expire  time %i", m_accessToken.getExp());
  if (m_accessToken.isInitialized() && !m_accessToken.isExpired(20 * 60))
  {
    // API token exists and is valid, more than x in future
    kodi::Log(ADDON_LOG_DEBUG, "[login check] old token still valid");
    return WAIPU_LOGIN_STATUS::OK;
  }

  if (m_refreshToken.isInitialized() && !m_refreshToken.isExpired())
  {
    // Since the refresh token is valid for a long time, we do not check expiration for now
    // refresh API token
    std::string req = "refresh_token=" + Utils::UrlEncode(m_refreshToken.getToken()) +
                      "&grant_type=refresh_token" + "&waipu_device_id=" + m_device_id;
    kodi::Log(ADDON_LOG_DEBUG, "[login check] Login-Request (refresh)");
    return OAuthRequest(req);
  }

  if (m_provider == WAIPU_PROVIDER_WAIPU)
  {
    kodi::Log(ADDON_LOG_DEBUG, "[login check] WAIPU.TV LOGIN...");

    // get API by login user/pw
    std::string req = "username=" + Utils::UrlEncode(m_username) +
                      "&password=" + Utils::UrlEncode(m_password) + "&grant_type=password" +
                      "&waipu_device_id=" + m_device_id;
    kodi::Log(ADDON_LOG_DEBUG, "[login check] Login-Request (user/pw)");
    return OAuthRequest(req);
  }

  // waipu oauth device workflow
  return DeviceLogin("waipu");
}

void WaipuData::EPGTaskThread()
{
  nlohmann::json epgDoc;
  while (true)
  {
    std::optional<EPGQueueTask> epgTaskOpt = m_queue_epgtag_tasks.pop();
    if (!epgTaskOpt)
      return;

    EPGQueueTask epgTask = std::move(*epgTaskOpt);

    kodi::Log(ADDON_LOG_DEBUG, "[epg-details] process %s", epgTask.epgid.c_str());

    std::string jsonEpg = HttpGet("https://epg-cache.waipu.tv/api/programs/" + epgTask.epgid);
    kodi::Log(ADDON_LOG_DEBUG, "[epg-details] %s", jsonEpg.c_str());
    if (jsonEpg.empty())
    {
      kodi::Log(ADDON_LOG_ERROR, "[epg-details] empty server response");
      std::this_thread::sleep_for(std::chrono::milliseconds(3000));
      continue;
    }

    try
    {
      epgDoc = nlohmann::json::parse(jsonEpg);
    }
    catch (const nlohmann::json::parse_error&)
    {
      kodi::Log(ADDON_LOG_ERROR, "[epg-details] ERROR: error while parsing json");
      std::this_thread::sleep_for(std::chrono::milliseconds(3000));
      continue;
    }

    if (!epgDoc.contains("id"))
    {
      kodi::Log(ADDON_LOG_ERROR, "[epg-details] ERROR: Missing epg id");
      std::this_thread::sleep_for(std::chrono::milliseconds(3000));
      continue;
    }

    kodi::addon::PVREPGTag epgTag =
        ParseEPGTagEntry(epgDoc, epgTask.kodiChannelID, epgTask.waipuChannelID, false);
    kodi::addon::CInstancePVRClient::EpgEventStateChange(epgTag, EPG_EVENT_UPDATED);
    kodi::Log(ADDON_LOG_DEBUG, "[epg-details] updated %s", epgTag.GetTitle().c_str());
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
}

void WaipuData::LoginThread()
{
  while (true)
  {
    {
      std::unique_lock<std::mutex> lock(m_loginMutex);
      m_loginCv.wait_until(lock, std::chrono::system_clock::from_time_t(m_nextLoginAttempt),
                           [this] { return !m_loginThreadRunning.load(); });
    }

    if (!m_loginThreadRunning)
      return;

    if (m_login_status == WAIPU_LOGIN_STATUS::INVALID_CREDENTIALS)
    {
      // Credentials are wrong - no point retrying until they change.
      // Wait indefinitely for a wake-up signal (e.g. settings change or shutdown).
      std::unique_lock<std::mutex> lock(m_loginMutex);
      m_loginCv.wait(lock, [this] { return !m_loginThreadRunning.load(); });
      continue;
    }

    if (m_login_failed_counter >= WAIPU_LOGIN_FAILED_LOCK_LIMIT)
    {
      kodi::Log(ADDON_LOG_ERROR, "[API LOGIN] Reset login lock due to timer");
      m_login_failed_counter = 0;
    }

    auto previousStatus = m_login_status.load();
    m_login_status = Login();

    m_nextLoginAttempt = std::time(0) + 1;
    if (m_login_status == WAIPU_LOGIN_STATUS::OK)
    {
      // login okay, reset counter
      m_login_failed_counter = 0;

      kodi::addon::CInstancePVRClient::ConnectionStateChange("Connected",
                                                             PVR_CONNECTION_STATE_CONNECTED, "");
      m_nextLoginAttempt = std::time(0) + 60;

      if (previousStatus != m_login_status || m_lastUpdate < std::time(0) - 30 * 60)
      {
        m_lastUpdate = std::time(0);
        kodi::addon::CInstancePVRClient::TriggerChannelUpdate();
        if (previousStatus != m_login_status)
          RequestRecordingsRefresh(false);
      }

      continue;
    }
    else if (m_login_status == WAIPU_LOGIN_STATUS::INVALID_CREDENTIALS)
    {
      kodi::QueueNotification(QUEUE_ERROR, "", kodi::addon::GetLocalizedString(30030));
    }

    kodi::addon::CInstancePVRClient::ConnectionStateChange("Connecting",
                                                           PVR_CONNECTION_STATE_CONNECTING, "");

    if (m_login_status == WAIPU_LOGIN_STATUS::NO_NETWORK)
    {
      m_nextLoginAttempt = std::time(0) + 30;
      continue;
    }

    if (++m_login_failed_counter >= WAIPU_LOGIN_FAILED_LOCK_LIMIT)
      m_nextLoginAttempt = std::time(0) + 180;
  }
}

bool WaipuData::ParseAccessToken()
{
  if (!m_accessToken.isInitialized() || m_accessToken.isExpired())
  {
    m_login_status = WAIPU_LOGIN_STATUS::UNKNOWN;
    kodi::Log(ADDON_LOG_ERROR, "[jwt_doc] ERROR: error while parsing json (error/expired)");
    return false;
  }

  m_userhandle = m_accessToken.getFieldUserHandle();
  kodi::Log(ADDON_LOG_DEBUG, "[jwt] userHandle: %s", m_userhandle.empty() ? "missing" : "present");
  // generate the license
  std::string license_plain = "{\"merchant\" : \"exaring\", \"sessionId\" : \"default\", "
                              "\"userId\" : \"" +
                              m_userhandle + "\"}";
  m_license = base64_encode(license_plain.c_str(), license_plain.length());

  m_account_replay_allowed = m_accessToken.getFieldInstantRestart();
  kodi::Log(ADDON_LOG_DEBUG, "[jwt] Account InstantStart: %i", m_account_replay_allowed);

  m_account_hours_recording = m_accessToken.getFieldHoursRecording();
  kodi::Log(ADDON_LOG_DEBUG, "[jwt] Account HoursReording: %i", m_account_hours_recording);

  const std::string account_subscription = m_accessToken.getFieldSubscription();
  kodi::addon::SetSettingString("status_subscription", account_subscription);

  const std::string account_email = m_accessToken.getFieldEmail();
  kodi::addon::SetSettingString("status_account", account_email);

  m_login_status = WAIPU_LOGIN_STATUS::OK;
  return true;
}

std::string WaipuData::GetAccessToken() const
{
  std::shared_lock<std::shared_mutex> lock(m_tokenMutex);
  return m_accessToken.getToken();
}

const std::map<std::string, std::string> WaipuData::GetOAuthDeviceCode(const std::string& tenant)
{
  kodi::Log(ADDON_LOG_DEBUG, "[device] GetOAuthDeviceCode, tenant '%s'", tenant.c_str());
  std::string jsonString;
  std::map<std::string, std::string> result;
  // curl request
  Curl curl;
  int statusCode = 0;
  curl.AddHeader("Authorization", "Basic YW5kcm9pZENsaWVudDpzdXBlclNlY3JldA==");
  curl.AddHeader("Content-Type", "application/json");
  curl.AddHeader("User-Agent", WAIPU_USER_AGENT);
  jsonString = HttpRequestToCurl(curl, "POST", "https://auth.waipu.tv/oauth/device_authorization",
                                 "{\"client_id\":\"" + tenant + "\", \"waipu_device_id\":\"" +
                                     m_device_id + "\"}",
                                 statusCode);

  kodi::Log(ADDON_LOG_DEBUG, "[login check] GetOAuthDeviceCode-response: (HTTP %i)", statusCode);

  if (jsonString.empty() && statusCode == -1)
  {
    // no network connection?
    kodi::Log(ADDON_LOG_ERROR, "[GetOAuthDeviceCode] no network connection");
    return result;
  }

  if (!jsonString.empty())
  {
    nlohmann::json doc;
    try
    {
      doc = nlohmann::json::parse(jsonString);
    }
    catch (const nlohmann::json::parse_error&)
    {
      kodi::Log(ADDON_LOG_ERROR, "[GetOAuthDeviceCode] ERROR: error while parsing json");
      return result;
    }
    for (const std::string key :
         {"verification_uri", "user_code", "device_code", "verification_uri_complete"})
    {
      if (doc.contains(key))
      {
        const std::string value = doc[key].get<std::string>();
        kodi::Log(ADDON_LOG_DEBUG, "[GetOAuthDeviceCode] found %s", key.c_str());
        result[key] = value;
      }
    }
  }
  return result;
}

const std::map<std::string, std::string> WaipuData::CheckOAuthState(const std::string& device_code)
{
  kodi::Log(ADDON_LOG_DEBUG, "[device] CheckOAuthState");
  std::string jsonString;
  std::map<std::string, std::string> result;
  // curl request
  Curl curl;
  int statusCode = 0;
  curl.AddHeader("Authorization", "Basic YW5kcm9pZENsaWVudDpzdXBlclNlY3JldA==");
  curl.AddHeader("User-Agent", WAIPU_USER_AGENT);
  jsonString = HttpRequestToCurl(
      curl, "POST", "https://auth.waipu.tv/oauth/token",
      "device_code=" + device_code +
          "&grant_type=urn:ietf:params:oauth:grant-type:device_code&waipu_device_id=" + m_device_id,
      statusCode);

  kodi::Log(ADDON_LOG_DEBUG, "[login check] CheckOAuthState-response: (HTTP %i)", statusCode);

  if (jsonString.empty() && statusCode == -1)
  {
    // no network connection?
    kodi::Log(ADDON_LOG_ERROR, "[CheckOAuthState] no network connection");
    return result;
  }

  if (!jsonString.empty())
  {
    nlohmann::json doc;
    try
    {
      doc = nlohmann::json::parse(jsonString);
    }
    catch (const nlohmann::json::parse_error&)
    {
      kodi::Log(ADDON_LOG_ERROR, "[CheckOAuthState] ERROR: error while parsing json");
      return result;
    }
    for (const std::string key : {"access_token", "refresh_token", "token_type"})
    {
      if (doc.contains(key))
      {
        const std::string value = doc[key].get<std::string>();
        kodi::Log(ADDON_LOG_DEBUG, "[CheckOAuthState] found %s", key.c_str());
        result[key] = value;
      }
    }
  }
  return result;
}

WAIPU_LOGIN_STATUS WaipuData::OAuthRequest(const std::string& postData)
{
  std::string jsonString;
  // curl request
  Curl curl;
  int statusCode = 0;
  curl.AddHeader("Authorization", "Basic YW5kcm9pZENsaWVudDpzdXBlclNlY3JldA==");
  //  curl.AddHeader("Content-Type", "application/x-www-form-urlencoded");
  curl.AddHeader("User-Agent", WAIPU_USER_AGENT);
  jsonString =
      HttpRequestToCurl(curl, "POST", "https://auth.waipu.tv/oauth/token", postData, statusCode);

  kodi::Log(ADDON_LOG_DEBUG, "[OAuthRequest] Login-response: (HTTP %i)", statusCode);

  if (statusCode == -1)
  {
    // no network connection?
    kodi::Log(ADDON_LOG_ERROR, "[OAuthRequest] no network connection");
    return WAIPU_LOGIN_STATUS::NO_NETWORK;
  }
  else if (statusCode == 401)
  {
    if (m_refreshToken.isInitialized() && !m_refreshToken.isExpired())
    {
      // we used invalid refresh token, delete it
      m_refreshToken = JWT();
      return WAIPU_LOGIN_STATUS::UNKNOWN;
    }
    // invalid credentials
    return WAIPU_LOGIN_STATUS::INVALID_CREDENTIALS;
  }

  if (jsonString.empty())
    return WAIPU_LOGIN_STATUS::UNKNOWN;

  nlohmann::json doc;
  try
  {
    doc = nlohmann::json::parse(jsonString);
  }
  catch (const nlohmann::json::parse_error&)
  {
    kodi::Log(ADDON_LOG_ERROR, "[OAuthRequest] ERROR: error while parsing json");
    return WAIPU_LOGIN_STATUS::UNKNOWN;
  }

  if (doc.contains("error"))
  {
    if (doc["error"] == "invalid_request")
    {
      kodi::Log(ADDON_LOG_ERROR, "[OAuthRequest] ERROR: invalid credentials?");
      return WAIPU_LOGIN_STATUS::INVALID_CREDENTIALS;
    }

    // unhandled error -> handle if known
    std::string err = doc["error"].get<std::string>();
    kodi::Log(ADDON_LOG_ERROR, "[OAuthRequest] ERROR: (%s)", err.c_str());
    return WAIPU_LOGIN_STATUS::UNKNOWN;
  }

  auto newAccessToken = JWT(doc["access_token"].get<std::string>());
  std::string refresh_token = doc["refresh_token"].get<std::string>();

  {
    std::unique_lock<std::shared_mutex> lock(m_tokenMutex);
    m_accessToken = std::move(newAccessToken);
    if (!refresh_token.empty())
      m_refreshToken = JWT(refresh_token);
  }

  if (!refresh_token.empty())
    kodi::addon::SetSettingString("refresh_token", refresh_token);

  return ParseAccessToken() ? WAIPU_LOGIN_STATUS::OK : WAIPU_LOGIN_STATUS::UNKNOWN;
}

WAIPU_LOGIN_STATUS WaipuData::DeviceLogin(const std::string& tenant)
{
  WAIPU_LOGIN_STATUS ret = WAIPU_LOGIN_STATUS::INVALID_CREDENTIALS;

  kodi::Log(ADDON_LOG_DEBUG, "[DeviceLogin] waipu.tv DeviceLogin, tenant '%s' ...", tenant.c_str());

  const std::map<std::string, std::string> deviceCodeMap = GetOAuthDeviceCode(tenant);
  if (!deviceCodeMap.count("verification_uri") || !deviceCodeMap.count("user_code") ||
      !deviceCodeMap.count("device_code"))
  {
    kodi::Log(ADDON_LOG_DEBUG, "OAuth missing response");
    return ret;
  }

  MDNS mdns;
  mdns.StartRegistrationService(deviceCodeMap.find("user_code")->second);

  std::string code_req =
      "device_code=" + deviceCodeMap.find("device_code")->second +
      "&grant_type=urn:ietf:params:oauth:grant-type:device_code&waipu_device_id=" + m_device_id;
  kodi::Log(ADDON_LOG_DEBUG, "Create Login Progress");
  kodi::gui::dialogs::CProgress* progress = new kodi::gui::dialogs::CProgress;
  progress->SetHeading("pvr.waipu - " + tenant + " Login");
  progress->SetLine(1, "1) " + kodi::addon::GetLocalizedString(30039) + " " +
                           deviceCodeMap.find("verification_uri")->second);
  progress->SetLine(2, "2) " + kodi::addon::GetLocalizedString(30040));
  progress->SetLine(3, "3) " + kodi::addon::GetLocalizedString(30041) + " " +
                           deviceCodeMap.find("user_code")->second);
  progress->SetCanCancel(true);
  progress->ShowProgressBar(true);
  progress->Open();
  for (unsigned int i = 0; i < 100; i += 1)
  {
    progress->SetPercentage(i);
    if (OAuthRequest(code_req) == WAIPU_LOGIN_STATUS::OK)
    {
      ret = WAIPU_LOGIN_STATUS::OK;
      kodi::Log(ADDON_LOG_DEBUG, "OAuth success!");
      break;
    }

    kodi::Log(ADDON_LOG_DEBUG, "OAuth pending");

    if (progress->IsCanceled())
    {
      progress->Abort();
      ret = WAIPU_LOGIN_STATUS::INVALID_CREDENTIALS;
      kodi::Log(ADDON_LOG_DEBUG, "OAuth login canceled");
      break;
    }
    std::this_thread::sleep_for(std::chrono::seconds(3));
  }

  progress->Abort();
  delete progress;

  mdns.StopRegistrationService();

  return ret;
}

bool WaipuData::RefreshDeviceCapabiltiesToken()
{
  kodi::Log(ADDON_LOG_DEBUG, "%s - Creating the waipu.tv PVR add-on", __FUNCTION__);

  kodi::Log(ADDON_LOG_DEBUG, "[device token] expire time %i", m_deviceCapabilitiesToken.getExp());
  if (m_deviceCapabilitiesToken.isInitialized() && !m_deviceCapabilitiesToken.isExpired(5 * 60))
  {
    // device token exists and is valid, more than x in future
    kodi::Log(ADDON_LOG_DEBUG, "[device token] old token still valid, no need to refresh");
    return true;
  }

  // Get new device token
  kodi::Log(ADDON_LOG_DEBUG, "[device token] New deviceToken required...");

  // \"sdpalp25\": false, \"sdpalp50\": false, \"hd720p25\": false, \"hd720p50\": false,
  std::string appVersion;
  GetBackendVersion(appVersion);

  kodi_version_t kodi_version;
  kodi::KodiVersion(kodi_version);

  bool cap_audio_aac = kodi::addon::GetSettingBoolean("streaming_capabilities_audio_aac", false);

  std::string capabilitesData =
      "{\"type\": \"receiver\", \"model\": \"Kodi " + std::to_string(kodi_version.major) + "." +
      std::to_string(kodi_version.minor) +
      "\", \"manufacturer\": \"Team Kodi\", "
      "\"platform\": \"Kodi " +
      std::to_string(kodi_version.major) + "." + std::to_string(kodi_version.minor) +
      "-pvr.waipu\", \"appVersion\": \"" + appVersion +
      "\", \"capabilities\": {\"audio\": {\"aac\": " + (cap_audio_aac ? "true" : "false") +
      "},\"video\": { ";

  std::vector<std::string> video_cap_options = {"sdpalp25",    "sdpalp50",   "hd720p25",
                                                "hd720p50",    "hd1080p25",  "hd1080p50",
                                                "hevc1080p50", "hevc2160p50"};
  bool first = true;
  for (const std::string& cap_option : video_cap_options)
  {
    bool cap_value =
        kodi::addon::GetSettingBoolean("streaming_capabilities_video_" + cap_option, false);
    capabilitesData +=
        std::string(first ? "" : ",") + "\"" + cap_option + "\": " + (cap_value ? "true" : "false");
    first = false;
  }
  capabilitesData += "}}}";

  std::string jsonDeviceToken =
      HttpPost("https://device-capabilities.waipu.tv/api/device-capabilities", capabilitesData,
               {{"Content-Type", "application/vnd.dc.device-info-v1+json"},
                {"X-USERCONTEXT-USERHANDLE", m_userhandle.c_str()}});

  nlohmann::json deviceTokenDoc;
  try
  {
    deviceTokenDoc = nlohmann::json::parse(jsonDeviceToken);
  }
  catch (const nlohmann::json::parse_error&)
  {
    kodi::Log(ADDON_LOG_DEBUG, "[X-Device-Token] parse error :(");
    return false;
  }

  if (deviceTokenDoc.contains("token"))
  {
    m_deviceCapabilitiesToken = JWT(deviceTokenDoc["token"].get<std::string>());
    kodi::Log(ADDON_LOG_DEBUG, "[X-Device-Token] discovered token, exp: %i",
              m_deviceCapabilitiesToken.getExp());
    return true;
  }

  kodi::Log(ADDON_LOG_DEBUG, "[X-Device-Token] unknown error :(");
  return false;
}

void WaipuData::ReadSettings()
{
  kodi::Log(ADDON_LOG_DEBUG, "waipu.tv function call: [%s]", __FUNCTION__);

  m_username = kodi::addon::GetSettingString("username");
  m_password = kodi::addon::GetSettingString("password");
  m_protocol = kodi::addon::GetSettingString("protocol", "auto");
  m_provider = kodi::addon::GetSettingEnum<WAIPU_PROVIDER>("provider_select", WAIPU_PROVIDER_WAIPU);
  m_channel_filter = kodi::addon::GetSettingEnum<WAIPU_CHANNEL_IMPORT_FILTER>(
      "channel_import_filter", CHANNEL_FILTER_ALL_VISIBLE);
  m_epg_show_preview_images = kodi::addon::GetSettingBoolean("epg_show_preview_images");
  m_channel_icons_cache = kodi::addon::GetSettingBoolean("channel_icons_cache");
  m_live_timeshift_program_start = kodi::addon::GetSettingBoolean("live_timeshift_program_start");
  m_recordings_backend_handle_position =
      kodi::addon::GetSettingBoolean("recordings_backend_handle_position");
  m_refreshToken = JWT(kodi::addon::GetSettingString("refresh_token", ""));
  m_first_channel_number = kodi::addon::GetSettingInt("first_channel_number");

  m_device_id = kodi::addon::GetSettingString("device_id_uuid4");
  if (m_device_id.empty())
  {
    m_device_id = Utils::CreateUUID();
    kodi::addon::SetSettingString("device_id_uuid4", m_device_id);
    // new device id -> force new login
    m_refreshToken = JWT();
  }

  kodi::Log(ADDON_LOG_DEBUG, "End Readsettings");
}

ADDON_STATUS WaipuData::SetSetting(const std::string& settingName,
                                   const kodi::addon::CSettingValue& settingValue)
{
  if (settingName == "username")
  {
    std::string username = settingValue.GetString();
    if (username != m_username)
    {
      m_username = username;
      m_login_failed_counter = 0;
      kodi::addon::SetSettingString("refresh_token", "");
      return ADDON_STATUS_NEED_RESTART;
    }
  }
  else if (settingName == "password")
  {
    std::string password = settingValue.GetString();
    if (password != m_password)
    {
      m_login_failed_counter = 0;
      m_password = password;
      kodi::addon::SetSettingString("refresh_token", "");
      return ADDON_STATUS_NEED_RESTART;
    }
  }
  else if (settingName == "protocol")
  {
    m_protocol = settingValue.GetString();
    return ADDON_STATUS_OK;
  }
  else if (settingName == "epg_show_preview_images")
  {
    m_epg_show_preview_images = settingValue.GetBoolean();
    return ADDON_STATUS_OK;
  }
  else if (settingName == "channel_icons_cache")
  {
    const bool tmpChannelIconsCache = settingValue.GetBoolean();
    if (tmpChannelIconsCache != m_channel_icons_cache)
    {
      m_channel_icons_cache = tmpChannelIconsCache;
      // reload channels to update icon paths
      m_channels.clear();
      kodi::addon::CInstancePVRClient::TriggerChannelUpdate();
      return ADDON_STATUS_OK;
    }
  }
  else if (settingName == "live_timeshift_program_start")
  {
    m_live_timeshift_program_start = settingValue.GetBoolean();
    return ADDON_STATUS_OK;
  }
  else if (settingName == "provider_select")
  {
    WAIPU_PROVIDER tmpProvider = settingValue.GetEnum<WAIPU_PROVIDER>();
    if (tmpProvider != m_provider)
    {
      m_login_failed_counter = 0;
      m_provider = tmpProvider;
      kodi::addon::SetSettingString("refresh_token", "");
      return ADDON_STATUS_NEED_RESTART;
    }
  }
  else if (settingName == "channel_import_filter")
  {
    WAIPU_CHANNEL_IMPORT_FILTER tmpFilter = settingValue.GetEnum<WAIPU_CHANNEL_IMPORT_FILTER>();
    if (tmpFilter != m_channel_filter)
    {
      m_channel_filter = tmpFilter;
      // reload channels
      m_channels.clear();
      kodi::addon::CInstancePVRClient::TriggerChannelUpdate();
      return ADDON_STATUS_OK;
    }
  }
  else if (settingName == "first_channel_number")
  {
    const int tmp_first_channel_number = settingValue.GetInt();
    if (m_first_channel_number != tmp_first_channel_number)
    {
      m_first_channel_number = tmp_first_channel_number;
      // kodi does not update channel ID without restart
      return ADDON_STATUS_NEED_RESTART;
    }
  }
  else if (settingName.rfind("streaming_capabilities_", 0) == 0)
  {
    // settings name begins with "streaming_capabilities_"
    // reset capabilities to force refresh
    m_deviceCapabilitiesToken = JWT();
  }
  else if (settingName == "refresh_reset" && settingValue.GetBoolean())
  {
    kodi::addon::SetSettingBoolean("refresh_reset", false);
    kodi::addon::SetSettingString("status_subscription", "-");
    kodi::addon::SetSettingString("status_account", "-");
    kodi::addon::SetSettingString("refresh_token", "");
    return ADDON_STATUS_NEED_RESTART;
  }
  else if (settingName == "recordings_additional_infos")
  {
    RequestRecordingsRefresh(true);
  }
  else if (settingName == "recordings_backend_handle_position")
  {
    if (settingValue.GetBoolean() != m_recordings_backend_handle_position)
    {
      m_recordings_backend_handle_position = settingValue.GetBoolean();
      return ADDON_STATUS_NEED_RESTART;
    }
  }

  return ADDON_STATUS_OK;
}

PVR_ERROR WaipuData::GetCapabilities(kodi::addon::PVRCapabilities& capabilities)
{
  capabilities.SetSupportsEPG(true);
  capabilities.SetSupportsTV(true);
  capabilities.SetSupportsRecordings(true);
  capabilities.SetSupportsRecordingsDelete(true);
  capabilities.SetSupportsTimers(true);
  capabilities.SetSupportsChannelGroups(true);

  const bool handle_position =
      kodi::addon::GetSettingBoolean("recordings_backend_handle_position", false);
  capabilities.SetSupportsLastPlayedPosition(handle_position);

  return PVR_ERROR_NO_ERROR;
}

PVR_ERROR WaipuData::GetBackendName(std::string& name)
{
  name = "waipu.tv PVR add-on";
  return PVR_ERROR_NO_ERROR;
}

PVR_ERROR WaipuData::GetBackendVersion(std::string& version)
{
  version = STR(IPTV_VERSION);
  return PVR_ERROR_NO_ERROR;
}

const std::string& WaipuData::GetLicense()
{
  return m_license;
}

void WaipuData::SetStreamProperties(std::vector<kodi::addon::PVRStreamProperty>& properties,
                                    const std::string& url,
                                    bool realtime,
                                    bool playTimeshiftBuffer,
                                    const std::string& protocol)
{
  kodi::Log(ADDON_LOG_DEBUG, "[PLAY STREAM] url: %s", url.c_str());

  std::string streamUrl = url;
  properties.emplace_back(PVR_STREAM_PROPERTY_ISREALTIMESTREAM, realtime ? "true" : "false");

  const bool isHls = protocol == "hls" || protocol == "HLS";
  bool useFfmpegDirect =
      isHls && kodi::addon::GetSettingBoolean("streaming_use_ffmpegdirect", false);
  if (useFfmpegDirect && !Utils::CheckInputstreamInstalledAndEnabled("inputstream.ffmpegdirect"))
  {
    // fall back to inputstream.adaptive instead of letting Kodi's internal demuxer
    // open the stream (which fails the same way as ffmpegdirect without headers)
    kodi::addon::SetSettingBoolean("streaming_use_ffmpegdirect", false);
    useFfmpegDirect = false;
  }

  if ((protocol == "dash" || protocol == "MPEG_DASH") &&
      Utils::CheckInputstreamInstalledAndEnabled("inputstream.adaptive"))
  {
    // MPEG DASH
    kodi::Log(ADDON_LOG_DEBUG, "[PLAY STREAM] dash");
    properties.emplace_back(PVR_STREAM_PROPERTY_INPUTSTREAM, "inputstream.adaptive");
    properties.emplace_back(PVR_STREAM_PROPERTY_MIMETYPE, "application/xml+dash");

    if (playTimeshiftBuffer)
    {
      properties.emplace_back("inputstream.adaptive.play_timeshift_buffer", "true");
    }

    // get widevine license
    const std::string license = GetLicense();

    nlohmann::json drmConfig = {
        {"com.widevine.alpha",
         {{"license",
           {{"server_url", "https://drm.wpstr.tv/license-proxy-widevine/cenc/"},
            {"req_headers", "Content-Type=text%2Fxml&x-dt-custom-data=" + license},
            {"unwrapper", "json,base64"},
            {"unwrapper_params", {{"path_data", "license"}}}}}}}};

    properties.emplace_back("inputstream.adaptive.drm", drmConfig.dump());
  }
  else if (useFfmpegDirect)
  {
    // HLS
    kodi::Log(ADDON_LOG_DEBUG, "[PLAY STREAM] hls using inputstream.ffmpegdirect");

    // waipu.tv's edge answers HLS playlist requests without gzip support with
    // HTTP 406 ("client must support gzip encoding"). FFmpeg does not send
    // Accept-Encoding by default, and ffmpegdirect only forwards headers outside
    // its allowlist when they are prefixed with '!'.
    streamUrl += (streamUrl.find('|') == std::string::npos ? "|" : "&");
    streamUrl += "!Accept-Encoding=gzip";
    properties.emplace_back(PVR_STREAM_PROPERTY_INPUTSTREAM, "inputstream.ffmpegdirect");
    properties.emplace_back("inputstream.ffmpegdirect.manifest_type", "hls");
    properties.emplace_back(PVR_STREAM_PROPERTY_MIMETYPE, "application/x-mpegURL");
    properties.emplace_back("inputstream.ffmpegdirect.is_realtime_stream",
                            realtime ? "true" : "false");
  }
  else if (isHls && Utils::CheckInputstreamInstalledAndEnabled("inputstream.adaptive"))
  {
    kodi::Log(ADDON_LOG_DEBUG,
              "[SetStreamProperties] play protocol '%s' using inputstream adaptive",
              protocol.c_str());

    properties.emplace_back(PVR_STREAM_PROPERTY_INPUTSTREAM, "inputstream.adaptive");
    properties.emplace_back(PVR_STREAM_PROPERTY_MIMETYPE, "application/x-mpegURL");

    if (playTimeshiftBuffer)
    {
      properties.emplace_back("inputstream.adaptive.play_timeshift_buffer", "true");
    }
  }
  else
  {
    kodi::Log(
        ADDON_LOG_ERROR,
        "[SetStreamProperties] called with invalid protocol '%s' or missing inputstream addon.",
        protocol.c_str());
  }

  properties.emplace_back(PVR_STREAM_PROPERTY_STREAMURL, streamUrl);
}

bool WaipuData::LoadChannelData()
{
  if (m_channels.size() > 0)
    return true;

  // user wishes no channels, maybe just uses the plugin for recordings?
  if (m_channel_filter == CHANNEL_FILTER_NONE)
    return true;

  // no valid session
  if (!IsConnected())
    return false;

  std::lock_guard<std::mutex> lock(mutex);

  if (m_channels.size() > 0)
    return true;

  std::string stationConfigJson = HttpGet("https://web-proxy.waipu.tv/v2/station-config");
  kodi::Log(ADDON_LOG_DEBUG, "[%s] Station config JSON: %s", __FUNCTION__,
            stationConfigJson.c_str());

  nlohmann::json stationConfigDoc;
  try
  {
    stationConfigDoc = nlohmann::json::parse(stationConfigJson);
  }
  catch (const nlohmann::json::parse_error&)
  {
    kodi::Log(ADDON_LOG_ERROR, "[%s] Error while parsing station config JSON", __FUNCTION__);
    m_login_status = WAIPU_LOGIN_STATUS::UNKNOWN;
    return false;
  }
  if (!stationConfigDoc.contains("stations") || !stationConfigDoc["stations"].is_array())
  {
    kodi::Log(ADDON_LOG_ERROR, "[%s] Station config JSON contains no stations", __FUNCTION__);
    return false;
  }
  const auto& stationConfigs = stationConfigDoc["stations"];

  std::string userStationsJson =
      HttpGet("https://user-stations.waipu.tv/api/stations?omitted=false");
  kodi::Log(ADDON_LOG_DEBUG, "[%s] User stations JSON: %s", __FUNCTION__, userStationsJson.c_str());

  nlohmann::json doc;
  try
  {
    doc = nlohmann::json::parse(userStationsJson);
  }
  catch (const nlohmann::json::parse_error&)
  {
    kodi::Log(ADDON_LOG_ERROR, "[%s] Error while parsing user stations JSON", __FUNCTION__);
    m_login_status = WAIPU_LOGIN_STATUS::UNKNOWN;
    return false;
  }
  if (!doc.is_array())
  {
    kodi::Log(ADDON_LOG_ERROR, "[%s] User stations JSON is not an array", __FUNCTION__);
    return false;
  }

  m_channelGroups.clear();

  WaipuChannelGroup cgroup_fav;
  cgroup_fav.name = "Favoriten";

  WaipuChannelGroup cgroup_live;
  cgroup_live.name = "Live TV";

  WaipuChannelGroup cgroup_vod;
  cgroup_vod.name = "VoD";

  const std::string iconCacheDir = Utils::GetFilePath("channel_icons/");
  if (m_channel_icons_cache && !kodi::vfs::DirectoryExists(iconCacheDir))
    kodi::vfs::CreateDirectory(iconCacheDir);

  for (size_t i = 0; i < doc.size(); i++)
  {
    const auto& channel = doc[i];
    const std::string waipuId = JsonValue<std::string>(channel, "stationId", "");
    if (waipuId.empty())
    {
      kodi::Log(ADDON_LOG_DEBUG, "[%s] Skip channel without stationId at position %i", __FUNCTION__,
                static_cast<int>(i));
      continue;
    }
    if (JsonValue(channel, "locked", false))
    {
      kodi::Log(ADDON_LOG_DEBUG, "[%s] Skip locked channel '%s'", __FUNCTION__, waipuId.c_str());
      continue;
    }

    const auto& stationConfig =
        std::find_if(stationConfigs.begin(), stationConfigs.end(), [waipuId](const auto& v)
                     { return JsonValue<std::string>(v, "id", "") == waipuId; });
    if (stationConfig == stationConfigs.end())
    {
      kodi::Log(ADDON_LOG_DEBUG, "[%s] Skip channel '%s' without station config", __FUNCTION__,
                waipuId.c_str());
      continue;
    }

    WaipuChannel waipuChannel;

    waipuChannel.iChannelNumber = i + 1; // position
    waipuChannel.waipuID = waipuId; // waipu[id]
    // workaround: transform Station ID to uppercase, since old API (for recordings/timers) needs this
    std::transform(waipuChannel.waipuID.begin(), waipuChannel.waipuID.end(),
                   waipuChannel.waipuID.begin(), ::toupper);
    waipuChannel.iUniqueId = Utils::Hash(waipuId);
    waipuChannel.strChannelName =
        JsonValue<std::string>(channel, "displayName", waipuId); // waipu[displayName]

    std::string iconUrl = JsonValue<std::string>(*stationConfig, "logoTemplateUrl", "");
    if (iconUrl.empty())
    {
      kodi::Log(ADDON_LOG_DEBUG, "[%s] No logo template for channel '%s'", __FUNCTION__,
                waipuId.c_str());
    }
    else
    {
      iconUrl = std::regex_replace(iconUrl, std::regex("\\$\\{streamQuality\\}"),
                                   JsonValue<std::string>(channel, "streamQuality", ""));
      iconUrl = std::regex_replace(iconUrl, std::regex("\\$\\{shape\\}"), "standard");
      iconUrl = std::regex_replace(iconUrl, std::regex("\\$\\{resolution\\}"), "320x180");
    }
    // pass remote URL, Kodi's texture cache takes care of downloading and caching the icon
    waipuChannel.strIconPath = iconUrl;

    bool isGoogleVOD = false;
    if ((*stationConfig).contains("feeds") && (*stationConfig)["feeds"].is_array())
    {

      const auto& feeds = (*stationConfig)["feeds"];
      auto it = std::find(feeds.begin(), feeds.end(), "google_vod");

      if (it != feeds.end())
      {
        isGoogleVOD = true;
      }
    }
    waipuChannel.isGoogleVOD = isGoogleVOD;

    const auto& userSettings = JsonChild(channel, "userSettings");
    bool isFav = JsonValue(userSettings, "favorite", false);
    waipuChannel.isFavorite = isFav;
    bool isVisible = JsonValue(userSettings, "visible", true);
    waipuChannel.tvfuse = JsonValue(*stationConfig, "newTv", false);

    // skip if we do not enforce to show all
    if (m_channel_filter != CHANNEL_FILTER_ALL && !isVisible)
      continue;

    // Apply LiveTV filter (=!tvfuse)
    if (m_channel_filter == CHANNEL_FILTER_LIVE && waipuChannel.tvfuse)
      continue;

    // Apply Favourites filter
    if (m_channel_filter == CHANNEL_FILTER_FAVOURITES && !isFav)
      continue;

    // optional: keep a local copy of the icon in addon user data (survives addon updates and
    // can be replaced by a custom icon); fall back to the remote URL if the download fails
    if (m_channel_icons_cache)
    {
      const std::string iconPath = iconCacheDir + waipuChannel.waipuID + ".png";
      bool iconAvailable = kodi::vfs::FileExists(iconPath, true);
      if (!iconAvailable && !iconUrl.empty())
      {
        kodi::Log(ADDON_LOG_DEBUG, "[%s] Downloading channel logo %s to %s", __FUNCTION__,
                  iconUrl.c_str(), iconPath.c_str());
        iconAvailable = Utils::FileDownload(iconUrl, iconPath);
        if (!iconAvailable)
          kodi::Log(ADDON_LOG_ERROR, "[%s] Failed to download channel logo %s", __FUNCTION__,
                    iconUrl.c_str());
      }
      if (iconAvailable)
        waipuChannel.strIconPath = iconPath;
    }

    // user added channel to favorites
    if (isFav)
      cgroup_fav.channels.emplace_back(waipuChannel);

    if (waipuChannel.tvfuse) // Video on Demand channel
      cgroup_vod.channels.emplace_back(waipuChannel);
    else // Not VoD -> Live TV
      cgroup_live.channels.emplace_back(waipuChannel);

    kodi::Log(ADDON_LOG_DEBUG,
              "[channel] number: %i, tvfuse: %i, waipuId: %s, id: %i, name: %s, logo: %s",
              waipuChannel.iChannelNumber, waipuChannel.tvfuse, waipuChannel.waipuID.c_str(),
              waipuChannel.iUniqueId, waipuChannel.strChannelName.c_str(),
              waipuChannel.strIconPath.c_str());

    m_channels.emplace(waipuChannel.iUniqueId, waipuChannel);
  }

  if (!cgroup_fav.channels.empty())
    m_channelGroups.emplace_back(cgroup_fav);
  if (!cgroup_live.channels.empty())
    m_channelGroups.emplace_back(cgroup_live);
  if (!cgroup_vod.channels.empty())
    m_channelGroups.emplace_back(cgroup_vod);

  return true;
}

PVR_ERROR WaipuData::GetChannelsAmount(int& amount)
{
  if (!IsConnected())
    return PVR_ERROR_SERVER_ERROR;

  kodi::Log(ADDON_LOG_DEBUG, "waipu.tv function call: [%s]", __FUNCTION__);
  LoadChannelData();

  amount = static_cast<int>(m_channels.size());
  return PVR_ERROR_NO_ERROR;
}

PVR_ERROR WaipuData::GetChannels(bool radio, kodi::addon::PVRChannelsResultSet& results)
{
  if (!IsConnected())
    return PVR_ERROR_SERVER_ERROR;

  if (radio)
  {
    kodi::Log(ADDON_LOG_ERROR,
              "[%s] ERROR: Function was called with invalid parameter 'radio: true'", __FUNCTION__);
    return PVR_ERROR_INVALID_PARAMETERS;
  }

  kodi::Log(ADDON_LOG_DEBUG, "waipu.tv function call: [%s]", __FUNCTION__);
  LoadChannelData();

  for (const auto& [key, channel] : m_channels)
  {
    kodi::addon::PVRChannel kodiChannel;

    kodiChannel.SetUniqueId(channel.iUniqueId);
    kodiChannel.SetIsRadio(false);
    // set channel plus offset from settings:
    kodiChannel.SetChannelNumber(channel.iChannelNumber + m_first_channel_number - 1);
    kodiChannel.SetChannelName(channel.strChannelName);
    kodiChannel.SetIconPath(channel.strIconPath);
    kodiChannel.SetIsHidden(false);

    results.Add(kodiChannel);
  }
  return PVR_ERROR_NO_ERROR;
}

PVR_ERROR WaipuData::GetChannelStreamProperties(
    const kodi::addon::PVRChannel& channel,
    PVR_SOURCE source,
    std::vector<kodi::addon::PVRStreamProperty>& properties)
{
  LoadChannelData();
  PVR_ERROR ret = PVR_ERROR_FAILED;
  std::string protocol = m_protocol;
  if (protocol == "auto")
  {
    // use hls where possible, fallback to dash
    protocol = "dash";

    const auto& thisChannel = m_channels.find(channel.GetUniqueId());

    if (thisChannel != m_channels.end() &&
        (thisChannel->second.isGoogleVOD || m_hls_allowlist.contains(thisChannel->second.waipuID)))
    {
      protocol = "hls";
    }
    kodi::Log(ADDON_LOG_DEBUG, "protocol auto select: %s", protocol.c_str());
  }

  // optional: request the stream from the start of the running program (like playing an epg tag)
  // to get a timeshift buffer, but start playback at the live position
  std::string startTime = "";
  if (m_live_timeshift_program_start && m_account_replay_allowed)
  {
    const auto& liveChannel = m_channels.find(channel.GetUniqueId());
    if (liveChannel != m_channels.end() && !liveChannel->second.tvfuse)
    {
      const auto currentTag = GetCurrentEPGTag(liveChannel->second);
      bool isPlayable = false;
      if (currentTag && IsEPGTagPlayable(*currentTag, isPlayable) == PVR_ERROR_NO_ERROR &&
          isPlayable)
      {
        startTime = std::to_string(currentTag->GetStartTime());
        kodi::Log(ADDON_LOG_DEBUG, "[%s] timeshift from program start: %s", __FUNCTION__,
                  startTime.c_str());
      }
    }
  }

  // request silently if startTime is set: errors are handled by the fallback request
  std::string strUrl =
      GetChannelStreamURL(channel.GetUniqueId(), protocol, startTime, !startTime.empty());
  if (strUrl.empty() && !startTime.empty())
  {
    // fallback: plain live stream
    kodi::Log(ADDON_LOG_DEBUG, "[%s] fallback to live stream without timeshift", __FUNCTION__);
    strUrl = GetChannelStreamURL(channel.GetUniqueId(), protocol, "");
  }
  kodi::Log(ADDON_LOG_DEBUG, "Stream URL -> %s", strUrl.c_str());

  if (!strUrl.empty())
  {
    // do not play timeshift buffer: playback starts at the live position
    SetStreamProperties(properties, strUrl, true, false, protocol);
    const auto& lruChannel = m_channels.find(channel.GetUniqueId());
    if (lruChannel != m_channels.end())
      m_lruChannels.Touch(lruChannel->second.waipuID);
    ret = PVR_ERROR_NO_ERROR;
  }
  return ret;
}

std::string WaipuData::GetChannelStreamURL(int uniqueId,
                                           const std::string& protocol,
                                           const std::string& startTime,
                                           bool silent)
{
  if (!IsConnected())
  {
    kodi::Log(ADDON_LOG_DEBUG, "[GetStreamURL] No stream login");
    return "";
  }

  const auto& channel = m_channels.find(uniqueId);
  if (channel != m_channels.end())
  {
    kodi::Log(ADDON_LOG_DEBUG, "[GetStreamURL] Get live URL for channel %s",
              channel->second.strChannelName.c_str());

    // ensure device token is fresh
    RefreshDeviceCapabiltiesToken();

    std::string postData = "{\"stream\": { \"station\": \"" + channel->second.waipuID +
                           "\", \"protocol\": \"" + protocol +
                           "\", \"requestMuxInstrumentation\": false";
    if (!startTime.empty())
    {
      postData += ", \"startTime\": " + startTime;
    }
    postData += "}}";
    kodi::Log(ADDON_LOG_DEBUG, "[GetStreamURL] Post data: %s", postData.c_str());

    std::string jsonStreamURL =
        HttpPost("https://stream-url-provider.waipu.tv/api/stream-url", postData,
                 {{"Content-Type", "application/vnd.streamurlprovider.stream-url-request-v1+json"},
                  {"X-Device-Token", m_deviceCapabilitiesToken.getToken().c_str()}},
                 true);

    nlohmann::json streamURLDoc;
    try
    {
      streamURLDoc = nlohmann::json::parse(jsonStreamURL);
    }
    catch (const nlohmann::json::parse_error&)
    {
      kodi::Log(ADDON_LOG_ERROR, "[GetStreamURL] ERROR: error while parsing json");
      return "";
    }

    if (streamURLDoc.contains("status") && streamURLDoc["status"].get<int>() == 403 &&
        streamURLDoc.contains("title") && streamURLDoc.contains("detail"))
    {
      const std::string errorTitle = streamURLDoc["title"].get<std::string>();
      const std::string errorDetail = streamURLDoc["detail"].get<std::string>();

      if (silent)
      {
        // caller handles the error, e.g. by falling back to the live stream
        kodi::Log(ADDON_LOG_DEBUG, "[GetStreamURL] request denied: %s", errorDetail.c_str());
        return "";
      }

      if (errorDetail == "User is not allowed to view this channel")
      {
        // subscription expired? we need to refresh available channels
        m_channels.clear();
        kodi::addon::CInstancePVRClient::TriggerChannelUpdate();
      }

      kodi::gui::dialogs::OK::ShowAndGetInput(errorTitle, errorDetail);
      return "";
    }
    if (!streamURLDoc.contains("streamUrl"))
    {
      kodi::Log(ADDON_LOG_ERROR, "[GetStreamURL] ERROR: missing param streamUrl");
      kodi::Log(ADDON_LOG_ERROR, "[GetStreamURL] body: %s", jsonStreamURL.c_str());
      return "";
    }

    return streamURLDoc["streamUrl"].get<std::string>();
  }
  return "";
}

PVR_ERROR WaipuData::GetChannelGroupsAmount(int& amount)
{
  if (!IsConnected())
    return PVR_ERROR_SERVER_ERROR;

  LoadChannelData();
  amount = static_cast<int>(m_channelGroups.size());
  return PVR_ERROR_NO_ERROR;
}

PVR_ERROR WaipuData::GetChannelGroups(bool radio, kodi::addon::PVRChannelGroupsResultSet& results)
{
  if (!IsConnected())
    return PVR_ERROR_SERVER_ERROR;

  if (radio)
  {
    kodi::Log(ADDON_LOG_ERROR,
              "[%s] ERROR: Function was called with invalid parameter 'radio: true'", __FUNCTION__);
    return PVR_ERROR_INVALID_PARAMETERS;
  }

  LoadChannelData();
  std::vector<WaipuChannelGroup>::iterator it;
  for (it = m_channelGroups.begin(); it != m_channelGroups.end(); ++it)
  {
    kodi::addon::PVRChannelGroup kodiGroup;

    kodiGroup.SetPosition(0); /* not supported  */
    kodiGroup.SetIsRadio(false); /* is radio group */
    kodiGroup.SetGroupName(it->name);

    results.Add(kodiGroup);
  }
  return PVR_ERROR_NO_ERROR;
}

PVR_ERROR WaipuData::GetChannelGroupMembers(const kodi::addon::PVRChannelGroup& group,
                                            kodi::addon::PVRChannelGroupMembersResultSet& results)
{
  if (group.GetIsRadio())
  {
    kodi::Log(ADDON_LOG_ERROR, "[%s] ERROR: Function was called with a group having 'radio: true'",
              __FUNCTION__);
    return PVR_ERROR_INVALID_PARAMETERS;
  }

  LoadChannelData();
  for (const auto& cgroup : m_channelGroups)
  {
    if (cgroup.name != group.GetGroupName())
      continue;

    for (const auto& channel : cgroup.channels)
    {
      kodi::addon::PVRChannelGroupMember kodiGroupMember;

      kodiGroupMember.SetGroupName(group.GetGroupName());
      kodiGroupMember.SetChannelUniqueId(static_cast<unsigned int>(channel.iUniqueId));
      kodiGroupMember.SetChannelNumber(static_cast<unsigned int>(channel.iChannelNumber));

      results.Add(kodiGroupMember);
    }
    return PVR_ERROR_NO_ERROR;
  }

  return PVR_ERROR_NO_ERROR;
}

kodi::addon::PVREPGTag WaipuData::ParseEPGTagEntry(const nlohmann::json& tagEntry,
                                                   const int kodiChanneliUniqueId,
                                                   const std::string waipuChannelID,
                                                   const bool reSchedule)
{
  kodi::addon::PVREPGTag tag;

  // get id, example: 1f2b25b5-0a39-5957-b411-3825326a3e54
  const std::string epg_id = tagEntry["id"].get<std::string>();
  kodi::Log(ADDON_LOG_DEBUG, "[epg] epg_id: %s;", epg_id.c_str());
  int dirtyID = Utils::GetIDDirty(epg_id);
  kodi::Log(ADDON_LOG_DEBUG, "[epg] epg_id dirty: %i;", dirtyID);
  tag.SetUniqueBroadcastId(dirtyID);

  // channel ID
  tag.SetUniqueChannelId(kodiChanneliUniqueId);

  unsigned int flags = EPG_TAG_FLAG_UNDEFINED;

  // is recordable
  bool isRecordable = false;

  if (tagEntry.contains("recordingForbidden"))
  {
    isRecordable = !tagEntry["recordingForbidden"].get<bool>();
  }
  else if (tagEntry.contains("restrictions") &&
           tagEntry["restrictions"].contains("recordingForbidden"))
  {
    isRecordable = !tagEntry["restrictions"]["recordingForbidden"].get<bool>();
  }
  kodi::Log(ADDON_LOG_DEBUG, "[epg-new] recordable: %i;", isRecordable);
  if (isRecordable)
  {
    flags |= EPG_TAG_FLAG_IS_RECORDABLE_WAIPU;
    flags |= EPG_TAG_FLAG_INSTANT_RESTART_ALLOWED_WAIPU;
  }

  // set title
  if (tagEntry.contains("title") && !tagEntry["title"].is_null())
  {
    tag.SetTitle(tagEntry["title"].get<std::string>());
    kodi::Log(ADDON_LOG_DEBUG, "[epg] title: %s;", tagEntry["title"].get<std::string>().c_str());
  }
  else if (tagEntry.contains("textContent") && tagEntry["textContent"].contains("title"))
  {
    tag.SetTitle(tagEntry["textContent"]["title"].get<std::string>());
    kodi::Log(ADDON_LOG_DEBUG, "[epg] title: %s;",
              tagEntry["textContent"]["title"].get<std::string>().c_str());
  }

  // SetOriginalTitle
  if (tagEntry.contains("textContent") && tagEntry["textContent"].contains("titleOriginal"))
  {
    tag.SetOriginalTitle(tagEntry["textContent"]["titleOriginal"].get<std::string>());
  }

  // set startTime
  const std::string entryStartTime = tagEntry["startTime"].get<std::string>();
  tag.SetStartTime(Utils::StringToTime(entryStartTime));

  // set endTime
  const std::string entryEndTime = tagEntry["stopTime"].get<std::string>();
  tag.SetEndTime(Utils::StringToTime(entryEndTime));

  // set SetSeriesLink
  // example: https://play.waipu.tv/programm/n24/1f2b25b5-0a39-5957-b411-3825326a3e54
  tag.SetSeriesLink("https://play.waipu.tv/programm/" + waipuChannelID + "/" + epg_id);

  // epg preview image
  if (m_epg_show_preview_images && tagEntry.contains("previewImage"))
  {
    std::string tmp_img = tagEntry["previewImage"].get<std::string>();
    tag.SetIconPath(tmp_img);
    kodi::Log(ADDON_LOG_DEBUG, "[epg] previewImage: %s;", tmp_img.c_str());
  }
  else if (m_epg_show_preview_images && tagEntry.contains("imageUrls") &&
           tagEntry["imageUrls"].is_array() && tagEntry["imageUrls"].size() > 0)
  {
    std::string tmp_img = tagEntry["imageUrls"][0].get<std::string>();
    tmp_img = std::regex_replace(tmp_img, std::regex("\\$\\{resolution\\}"), "320x180");
    tag.SetIconPath(tmp_img);
    kodi::Log(ADDON_LOG_DEBUG, "[epg] previewImage: %s;", tmp_img.c_str());
  }

  if (tagEntry.contains("seriesId") && !tagEntry["seriesId"].is_null())
  {
    flags |= EPG_TAG_FLAG_IS_SERIES;
    tag.SetSeriesNumber(EPG_TAG_INVALID_SERIES_EPISODE);
  }
  else if (tagEntry.contains("series") && tagEntry["series"].contains("id"))
  {
    flags |= EPG_TAG_FLAG_IS_SERIES;
    tag.SetSeriesNumber(EPG_TAG_INVALID_SERIES_EPISODE);
  }

  // season & episode
  if (tagEntry.contains("series") && tagEntry["series"].contains("seasonNumber") &&
      tagEntry["series"].contains("episodeNumber"))
  {
    tag.SetSeriesNumber(
        Utils::StringToInt(tagEntry["series"]["seasonNumber"].get<std::string>(), 1));
    tag.SetEpisodeNumber(
        Utils::StringToInt(tagEntry["series"]["episodeNumber"].get<std::string>(), 1));
  }

  // episodeName
  if (tagEntry.contains("episodeTitle") && !tagEntry["episodeTitle"].is_null())
  {
    tag.SetEpisodeName(tagEntry["episodeTitle"].get<std::string>());
  }
  else if (tagEntry.contains("series") && tagEntry["series"].contains("episodeTitle"))
  {
    tag.SetEpisodeName(tagEntry["series"]["episodeTitle"].get<std::string>());
  }

  // description
  if (tagEntry.contains("textContent") && tagEntry["textContent"].contains("descLong"))
  {
    tag.SetPlot(tagEntry["textContent"]["descLong"].get<std::string>());
  }

  // cast
  if (tagEntry.contains("production") && tagEntry["production"].contains("castMembers") &&
      tagEntry["production"]["castMembers"].is_array())
  {
    std::string castStr = "";
    for (const auto& castEntry : tagEntry["production"]["castMembers"])
    {
      if (castEntry.contains("name") && castEntry.contains("role"))
      {
        castStr += castEntry["name"].get<std::string>() + " (" +
                   castEntry["role"].get<std::string>() + ")  ";
      }
    }
    kodi::Log(ADDON_LOG_DEBUG, "[epg] SetCast: %s;", castStr.c_str());
    tag.SetCast(castStr);
  }

  // year
  if (tagEntry.contains("production") && tagEntry["production"].contains("year"))
  {
    tag.SetYear(Utils::StringToInt(tagEntry["production"]["year"].get<std::string>(), 1970));
  }

  // genre
  std::string genreStr = "";
  if (tagEntry.contains("genre") && !tagEntry["genre"].is_null())
  {
    genreStr = tagEntry["genre"].get<std::string>();
  }
  else if (tagEntry.contains("contentMeta") && tagEntry["contentMeta"].contains("mainGenre"))
  {
    genreStr = tagEntry["contentMeta"]["mainGenre"].get<std::string>();
  }

  if (!genreStr.empty())
  {
    int genre = m_categories.Category(genreStr);
    if (genre)
    {
      tag.SetGenreSubType(genre & 0x0F);
      tag.SetGenreType(genre & 0xF0);
    }
    else
    {
      tag.SetGenreType(EPG_GENRE_USE_STRING);
      tag.SetGenreSubType(0); /* not supported */
      tag.SetGenreDescription(genreStr);
    }
  }

  if (reSchedule)
  {
    EPGQueueTask task;
    task.epgid = epg_id;
    task.waipuChannelID = waipuChannelID;
    task.kodiChannelID = kodiChanneliUniqueId;

    m_queue_epgtag_tasks.push(task);
  }

  tag.SetFlags(flags);
  return tag;
}

template<typename T>
struct HttpGetRequests
{
  HttpGetRequests(WaipuData* request, const std::string& url, T data)
    : url(url), request(request), data(std::move(data))
  {
  }

  void start()
  {
    f = std::async(std::launch::async, [&]() { return request->HttpGet(url); });
  }

  std::string url;
  WaipuData* request;
  std::future<std::string> f;
  T data;
};

PVR_ERROR WaipuData::GetEPGForChannel(int channelUid,
                                      time_t start,
                                      time_t end,
                                      kodi::addon::PVREPGTagsResultSet& results)
{
  if (!IsConnected())
    return PVR_ERROR_SERVER_ERROR;

  LoadChannelData();

  const int grid_align_hours = 4; // align 4h

  std::vector<HttpGetRequests<WaipuChannel>> requests{};

  const auto& channel = m_channels.find(channelUid);
  if (channel != m_channels.end())
  {

    std::string channelid = channel->second.waipuID;

    std::transform(channelid.begin(), channelid.end(), channelid.begin(), ::tolower);

    kodi::Log(ADDON_LOG_DEBUG, "[epg-new] channel: %s", channelid.c_str());

    int limit = 32;
    char startTimeBuf[30];

    while (start < end)
    {
      limit--;

      struct tm* tm = std::gmtime(&start);
      tm->tm_hour -= tm->tm_hour % grid_align_hours; // align to grid window
      kodi::Log(ADDON_LOG_DEBUG, "[epg-new] tm %d", tm->tm_hour);

      // 2024-05-17T17:00:00.000Z
      strftime(startTimeBuf, 30, "%Y-%m-%dT%H:00:00.000Z", tm);

      const std::string url =
          "https://epg-cache.waipu.tv/api/grid/" + channelid + "/" + startTimeBuf;
      requests.emplace_back(this, url, channel->second);

      start = start + grid_align_hours * 60 * 60;
      if (limit < 1)
        break;
    }
  }

  for (auto& request : requests)
    request.start();

  nlohmann::json epgDoc;
  for (auto& request : requests)
  {
    auto jsonEpg = request.f.get();

    kodi::Log(ADDON_LOG_DEBUG, "[epg-new] %s", jsonEpg.c_str());
    if (jsonEpg.empty())
    {
      kodi::Log(ADDON_LOG_ERROR, "[epg-new] empty server response");
      return PVR_ERROR_SERVER_ERROR;
    }

    try
    {
      epgDoc = nlohmann::json::parse(jsonEpg);
    }
    catch (const nlohmann::json::parse_error&)
    {
      kodi::Log(ADDON_LOG_ERROR, "[GetEPG] ERROR: error while parsing json");
      return PVR_ERROR_SERVER_ERROR;
    }
    if (!epgDoc.is_array())
    {
      kodi::Log(ADDON_LOG_ERROR, "[GetEPG] ERROR: error while parsing json");
      return PVR_ERROR_SERVER_ERROR;
    }

    kodi::Log(ADDON_LOG_DEBUG, "[epg-new] size: %i;", epgDoc.size());

    for (const auto& epgData : epgDoc)
    {
      // we limit epg details fetching to favorite channels and recently played channels (LRU),
      // because it takes a lot of time
      const auto& channel = request.data;
      results.Add(ParseEPGTagEntry(epgData, channel.iUniqueId, channel.waipuID,
                                   channel.isFavorite || m_lruChannels.Contains(channel.waipuID)));
    }
  }

  return PVR_ERROR_NO_ERROR;
}

std::optional<kodi::addon::PVREPGTag> WaipuData::GetCurrentEPGTag(const WaipuChannel& channel)
{
  const int grid_align_hours = 4; // align 4h

  std::string channelid = channel.waipuID;
  std::transform(channelid.begin(), channelid.end(), channelid.begin(), ::tolower);

  const time_t current_time = time(NULL);
  char startTimeBuf[30];

  // the running program may have started in the previous grid window
  for (const time_t gridTime : {current_time, current_time - grid_align_hours * 60 * 60})
  {
    struct tm* tm = std::gmtime(&gridTime);
    tm->tm_hour -= tm->tm_hour % grid_align_hours; // align to grid window

    // 2024-05-17T17:00:00.000Z
    strftime(startTimeBuf, 30, "%Y-%m-%dT%H:00:00.000Z", tm);

    const std::string jsonEpg =
        HttpGet("https://epg-cache.waipu.tv/api/grid/" + channelid + "/" + startTimeBuf);

    nlohmann::json epgDoc;
    try
    {
      epgDoc = nlohmann::json::parse(jsonEpg);
    }
    catch (const nlohmann::json::parse_error&)
    {
      kodi::Log(ADDON_LOG_ERROR, "[%s] ERROR: error while parsing json", __FUNCTION__);
      return std::nullopt;
    }
    if (!epgDoc.is_array())
    {
      kodi::Log(ADDON_LOG_ERROR, "[%s] ERROR: epg grid is not an array", __FUNCTION__);
      return std::nullopt;
    }

    for (const auto& epgData : epgDoc)
    {
      const std::string entryStartTime = JsonValue<std::string>(epgData, "startTime", "");
      const std::string entryEndTime = JsonValue<std::string>(epgData, "stopTime", "");
      if (JsonValue<std::string>(epgData, "id", "").empty() || entryStartTime.empty() ||
          entryEndTime.empty())
        continue;

      if (Utils::StringToTime(entryStartTime) <= current_time &&
          current_time < Utils::StringToTime(entryEndTime))
      {
        try
        {
          return ParseEPGTagEntry(epgData, channel.iUniqueId, channel.waipuID, false);
        }
        catch (const nlohmann::json::exception&)
        {
          kodi::Log(ADDON_LOG_ERROR, "[%s] ERROR: invalid epg entry", __FUNCTION__);
          return std::nullopt;
        }
      }
    }
  }

  kodi::Log(ADDON_LOG_DEBUG, "[%s] no running program found for channel '%s'", __FUNCTION__,
            channel.waipuID.c_str());
  return std::nullopt;
}

PVR_ERROR WaipuData::IsEPGTagRecordable(const kodi::addon::PVREPGTag& tag, bool& isRecordable)
{
  LoadChannelData();
  if (GetRecordingHours() == 0)
  {
    // recording option not available
    isRecordable = false;
    return PVR_ERROR_NO_ERROR;
  }

  time_t current_time;
  time(&current_time);
  if (tag.GetEndTime() < current_time)
  {
    // if tag is in past, no recording is possible
    isRecordable = false;
    return PVR_ERROR_NO_ERROR;
  }

  isRecordable = (tag.GetFlags() & EPG_TAG_FLAG_IS_RECORDABLE_WAIPU);
  return PVR_ERROR_NO_ERROR;
}

PVR_ERROR WaipuData::IsEPGTagPlayable(const kodi::addon::PVREPGTag& tag, bool& isPlayable)
{
  LoadChannelData();
  isPlayable = false;

  // check if channel is onDemand and allows playback
  const auto& channel = m_channels.find(tag.GetUniqueChannelId());
  if (channel != m_channels.end())
  {
    isPlayable = channel->second.tvfuse;
    if (isPlayable)
    {
      return PVR_ERROR_NO_ERROR;
    }
  }

  // check if program is running and replay allowed
  auto current_time = time(NULL);
  if (m_account_replay_allowed && current_time > tag.GetStartTime() &&
      (current_time < tag.GetEndTime() || current_time - 60 * 60 < tag.GetStartTime()))
  {
    isPlayable = (tag.GetFlags() & EPG_TAG_FLAG_INSTANT_RESTART_ALLOWED_WAIPU);
  }

  return PVR_ERROR_NO_ERROR;
}

std::string WaipuData::GetEPGTagStreamURL(const kodi::addon::PVREPGTag& tag,
                                          const std::string& protocol)
{
  // Get UUID from SeriesLink - workaround: better save UUID somewhere else
  const std::string series_link = tag.GetSeriesLink();
  if (series_link.empty())
    return "";
  kodi::Log(ADDON_LOG_DEBUG, "[play epg tag] Series Link: %s", series_link.c_str());
  std::vector<std::string> urlsplit;
  urlsplit = kodi::tools::StringUtils::Split(series_link, "/");
  const std::string programId = urlsplit.back();
  kodi::Log(ADDON_LOG_DEBUG, "[play epg tag] ProgramId: %s", programId.c_str());

  // https://epg-cache.waipu.tv/api/programs/ee05ce19-1b98-53c4-a4eb-2c9d912bb0b6
  std::string epgJSON = HttpGet("https://epg-cache.waipu.tv/api/programs/" + programId);

  nlohmann::json epgDoc;
  try
  {
    epgDoc = nlohmann::json::parse(epgJSON);
  }
  catch (const nlohmann::json::parse_error&)
  {
    kodi::Log(ADDON_LOG_DEBUG, "[play epg tag] error parse JSON %s", epgJSON.c_str());
    return "";
  }
  if (epgDoc.contains("newTvMeta") && epgDoc["newTvMeta"].contains("source"))
  {
    const std::string sourceURL = epgDoc["newTvMeta"]["source"].get<std::string>();
    kodi::Log(ADDON_LOG_DEBUG, "[play epg tag] sourceURL %s", sourceURL.c_str());
    std::string tunerJSON = HttpGet(sourceURL);

    nlohmann::json tunerDoc;
    try
    {
      tunerDoc = nlohmann::json::parse(tunerJSON);
    }
    catch (const nlohmann::json::parse_error&)
    {
      kodi::Log(ADDON_LOG_DEBUG, "[play epg tag] error parse JSON %s", epgJSON.c_str());
      return "";
    }
    if (tunerDoc.contains("player"))
    {
      if ((protocol == "hls" || protocol == "HLS") && tunerDoc["player"].contains("hls"))
        return tunerDoc["player"]["hls"].get<std::string>();
      if (tunerDoc["player"].contains("mpd"))
        return tunerDoc["player"]["mpd"].get<std::string>();
      kodi::Log(ADDON_LOG_DEBUG, "[play epg tag] No valid stream found");
    }
  }
  kodi::Log(ADDON_LOG_DEBUG, "[play epg tag] missing ['newTvMeta']['source'] in JSON %s",
            epgJSON.c_str());
  return "";
}

PVR_ERROR WaipuData::GetEPGTagStreamProperties(
    const kodi::addon::PVREPGTag& tag, std::vector<kodi::addon::PVRStreamProperty>& properties)
{
  kodi::Log(ADDON_LOG_DEBUG, "[EPG TAG] play it...");
  LoadChannelData();

  std::string protocol = m_protocol;
  if (protocol == "auto")
    protocol = "dash"; //fallback to dash

  std::string strUrl = "";

  const auto& thisChannel = m_channels.find(tag.GetUniqueChannelId());

  if (m_protocol == "auto" && thisChannel != m_channels.end() && thisChannel->second.isGoogleVOD)
    protocol = "hls"; // use hls for google channels in auto mode

  // check if VoD Channel and we can obtain newMediaURL
  if (thisChannel != m_channels.end() && thisChannel->second.tvfuse)
  {
    strUrl = GetEPGTagStreamURL(tag, protocol);
  }

  if (strUrl.empty())
  {
    // fallback: instant replay
    strUrl =
        GetChannelStreamURL(tag.GetUniqueChannelId(), protocol, std::to_string(tag.GetStartTime()));
    if (strUrl.empty())
    {
      return PVR_ERROR_FAILED;
    }
  }

  SetStreamProperties(properties, strUrl, true, true, protocol);

  if (thisChannel != m_channels.end())
    m_lruChannels.Touch(thisChannel->second.waipuID);

  return PVR_ERROR_NO_ERROR;
}

PVR_ERROR WaipuData::GetRecordingsAmount(bool deleted, int& amount)
{
  if (!IsConnected())
    return PVR_ERROR_SERVER_ERROR;

  std::lock_guard<std::mutex> lock(m_recordingsCacheMutex);
  amount = static_cast<int>(m_cachedRecordings.size());
  return PVR_ERROR_NO_ERROR;
}

namespace
{
// Kodi splits recording folders at '/', which would turn e.g. "Show 1/2" into nested folders.
std::string RecordingFolderName(const std::string& title)
{
  // U+2215 DIVISION SLASH looks like a slash but is no path separator
  std::string folder = title;
  kodi::tools::StringUtils::Replace(folder, "/", "\xE2\x88\x95");
  return folder;
}
} // namespace

kodi::addon::PVRRecording WaipuData::ParseRecordingEntry(const nlohmann::json& recordingEntry,
                                                         const std::string& groupTitle)
{

  kodi::addon::PVRRecording tag;
  bool isSeries = false;

  tag.SetIsDeleted(false);
  std::string recordingId = recordingEntry["id"].get<std::string>();
  tag.SetRecordingId(recordingId);
  tag.SetPlayCount(recordingEntry.value("fullyWatchedCount", 0));

  const std::string rec_title = recordingEntry["title"].get<std::string>();
  tag.SetTitle(rec_title);

  if (recordingEntry.contains("previewImage") && !recordingEntry["previewImage"].is_null())
  {
    std::string rec_img = recordingEntry["previewImage"].get<std::string>();
    rec_img = std::regex_replace(rec_img, std::regex("\\$\\{resolution\\}"), "320x180");
    tag.SetIconPath(rec_img);
    tag.SetThumbnailPath(rec_img);
  }

  tag.SetDuration(recordingEntry.value("durationSeconds", 0));

  if (recordingEntry.contains("positionPercentage") &&
      !recordingEntry["positionPercentage"].is_null() &&
      recordingEntry["positionPercentage"].is_number_integer())
  {
    int positionPercentage = recordingEntry["positionPercentage"].get<int>();
    int position = tag.GetDuration() * positionPercentage / 100;
    tag.SetLastPlayedPosition(position);
  }

  // recordingStartTime is about 5 minutes before the stream begins, which starts shortly before
  // the broadcast; show the broadcast start like the waipu apps do
  time_t recordingStartTime = 0;
  if (recordingEntry.contains("recordingStartTime") &&
      recordingEntry["recordingStartTime"].is_string())
    recordingStartTime =
        Utils::StringToTime(recordingEntry["recordingStartTime"].get<std::string>());
  if (recordingEntry.contains("epgStartTime") && recordingEntry["epgStartTime"].is_string())
    tag.SetRecordingTime(Utils::StringToTime(recordingEntry["epgStartTime"].get<std::string>()));
  else if (recordingStartTime > 0)
    tag.SetRecordingTime(recordingStartTime);

  if (recordingEntry.contains("genreDisplayName") && !recordingEntry["genreDisplayName"].is_null())
  {
    std::string genreStr = recordingEntry["genreDisplayName"].get<std::string>();
    int genre = m_categories.Category(genreStr);
    if (genre)
    {
      tag.SetGenreSubType(genre & 0x0F);
      tag.SetGenreType(genre & 0xF0);
    }
    else
    {
      tag.SetGenreType(EPG_GENRE_USE_STRING);
      tag.SetGenreSubType(0); /* not supported */
      tag.SetGenreDescription(genreStr);
    }
  }

  if (recordingEntry.contains("episodeTitle") && !recordingEntry["episodeTitle"].is_null())
  {
    tag.SetEpisodeName(recordingEntry["episodeTitle"].get<std::string>());
    isSeries = true;
  }

  if (recordingEntry.contains("season") && !recordingEntry["season"].is_null())
    tag.SetSeriesNumber(Utils::StringToInt(recordingEntry["season"].get<std::string>(),
                                           PVR_RECORDING_INVALID_SERIES_EPISODE));

  if (recordingEntry.contains("episode") && !recordingEntry["episode"].is_null())
    tag.SetEpisodeNumber(Utils::StringToInt(recordingEntry["episode"].get<std::string>(),
                                            PVR_RECORDING_INVALID_SERIES_EPISODE));

  // epg mapping
  if (recordingEntry.contains("programId") && !recordingEntry["programId"].is_null())
  {
    std::string epg_id = recordingEntry["programId"].get<std::string>();
    int dirtyID = Utils::GetIDDirty(epg_id);
    tag.SetEPGEventId(dirtyID);
  }

  // not every series is correctly tagged - lets assume recording groups are also series
  if (recordingEntry.contains("recordingGroup"))
    isSeries = true;

  if (isSeries)
  {
    tag.SetFlags(PVR_RECORDING_FLAG_IS_SERIES);
    tag.SetDirectory(RecordingFolderName(groupTitle.empty() ? rec_title : groupTitle));
  }

  if (kodi::addon::GetSettingBoolean("recordings_additional_infos", false))
  {
    auto details = m_recordingDetails.find(recordingId);
    if (details == m_recordingDetails.end())
    {
      std::string json = HttpGet("https://recording.waipu.tv/api/recordings/" + recordingId,
                                 {{"Accept", "application/vnd.waipu.recording-v4+json"}});
      kodi::Log(ADDON_LOG_DEBUG, "[recordings] %s", json.c_str());

      try
      {
        const nlohmann::json doc = nlohmann::json::parse(json);
        RecordingDetails parsed;
        if (doc.contains("stopTime") && doc["stopTime"].is_string())
          parsed.stopTime = Utils::StringToTime(doc["stopTime"].get<std::string>());
        if (doc.contains("programDetails"))
        {
          const auto& programDetails = doc["programDetails"];
          if (programDetails.contains("textContent"))
          {
            if (programDetails["textContent"].contains("descLong"))
              parsed.plot = programDetails["textContent"]["descLong"].get<std::string>();
            else if (programDetails["textContent"].contains("descShort"))
              parsed.plot = programDetails["textContent"]["descShort"].get<std::string>();
          }
          if (programDetails.contains("production") &&
              programDetails["production"].contains("year"))
          {
            parsed.year =
                Utils::StringToInt(programDetails["production"]["year"].get<std::string>(), 1970);
          }
        }
        details = m_recordingDetails.emplace(recordingId, std::move(parsed)).first;
      }
      catch (const nlohmann::json::exception&)
      {
      }
    }

    if (details != m_recordingDetails.end())
    {
      if (!details->second.plot.empty())
      {
        tag.SetPlot(details->second.plot);
        tag.SetPlotOutline(details->second.plot);
      }
      if (details->second.year > 0)
        tag.SetYear(details->second.year);

      // durationSeconds is the net length of the broadcast, the stream runs from 5 minutes after
      // recordingStartTime to stopTime (lead-out included); matches the stream unless waipu
      // started recording late
      constexpr time_t STREAM_START_OFFSET_SECONDS = 5 * 60;
      const time_t streamStart = recordingStartTime + STREAM_START_OFFSET_SECONDS;
      if (recordingStartTime > 0 && details->second.stopTime > streamStart)
        tag.SetDuration(static_cast<int>(details->second.stopTime - streamStart));
    }
  }
  return tag;
}

namespace
{
// Light refresh: one request for the top-level list, detects changes and rebuilds the timers.
constexpr std::chrono::minutes RECORDINGS_REFRESH_INTERVAL{5};
// Full refresh: also reloads all recording groups, catches changes the top-level list does not
// show (e.g. a new episode in an existing group, watched state, play position).
constexpr time_t RECORDINGS_FULL_REFRESH_SECONDS = 30 * 60;
constexpr time_t RECORDINGS_MIN_REFRESH_SECONDS = 60;
constexpr time_t RECORDING_POSITION_MAX_AGE_SECONDS = 60;
constexpr size_t RECORDING_GROUPS_PARALLEL_REQUESTS = 6;

const std::map<std::string, std::string> RECORDINGS_ACCEPT_HEADER = {
    {"Accept", "application/vnd.waipu.recordings-v4+json"}};

std::string GetStatus(const nlohmann::json& entry)
{
  return entry.contains("status") && entry["status"].is_string()
             ? entry["status"].get<std::string>()
             : "";
}

bool IsLocked(const nlohmann::json& entry)
{
  return entry.contains("locked") && entry["locked"].is_boolean() && entry["locked"].get<bool>();
}

size_t RecordingsFingerprint(const nlohmann::json& list)
{
  std::string signature;
  for (const auto& entry : list)
  {
    const std::string status = GetStatus(entry);
    if (status == "SCHEDULED")
      continue;

    signature += entry.contains("id") ? entry["id"].dump() : "";
    signature += ':' + status + ':';
    if (entry.contains("recordingGroup") && entry["recordingGroup"].is_number_integer())
      signature += std::to_string(entry["recordingGroup"].get<int>());
    if (IsLocked(entry))
      signature += ":locked";
    // group summaries change with new or watched episodes
    for (const char* field : {"totalEpisodeCount", "newEpisodeCount", "fullyWatchedCount",
                              "partiallyWatchedCount", "positionPercentage"})
    {
      if (entry.contains(field))
        signature += ':' + entry[field].dump();
    }
    signature += ';';
  }
  return std::hash<std::string>{}(signature);
}

size_t TimersFingerprint(const nlohmann::json& list)
{
  std::string signature;
  for (const auto& entry : list)
  {
    const std::string status = GetStatus(entry);
    if (status != "SCHEDULED" && status != "RECORDING")
      continue;
    signature += entry.dump() + ';';
  }
  return std::hash<std::string>{}(signature);
}
} // namespace

bool WaipuData::RefreshRecordings(bool force, bool notifyKodi)
{
  try
  {
    return DoRefreshRecordings(force, notifyKodi);
  }
  catch (const nlohmann::json::exception& e)
  {
    kodi::Log(ADDON_LOG_ERROR, "[%s] ERROR: %s", __FUNCTION__, e.what());
    return false;
  }
}

bool WaipuData::DoRefreshRecordings(bool force, bool notifyKodi)
{
  std::lock_guard<std::mutex> refreshLock(m_recordingsRefreshMutex);

  if (!IsConnected())
    return false;

  if (!notifyKodi)
  {
    std::lock_guard<std::mutex> lock(m_recordingsCacheMutex);
    if (m_recordingsCacheValid)
      return true;
  }

  LoadChannelData();

  const std::string listJSON =
      HttpGet("https://recording.waipu.tv/api/recordings", RECORDINGS_ACCEPT_HEADER);
  kodi::Log(ADDON_LOG_DEBUG, "[recordingGroupsJSON] %s", listJSON.c_str());

  nlohmann::json listDoc;
  try
  {
    listDoc = nlohmann::json::parse(listJSON);
  }
  catch (const nlohmann::json::parse_error&)
  {
    kodi::Log(ADDON_LOG_ERROR, "[%s] ERROR: error while parsing recordings list", __FUNCTION__);
    return false;
  }
  if (!listDoc.is_array())
  {
    kodi::Log(ADDON_LOG_ERROR, "[%s] ERROR: recordings list is not an array", __FUNCTION__);
    return false;
  }

  const time_t now = std::time(nullptr);
  const size_t recordingsFingerprint = RecordingsFingerprint(listDoc);
  const size_t timersFingerprint = TimersFingerprint(listDoc);

  bool cacheValid;
  bool recordingsListChanged;
  bool fullRefreshDue;
  {
    std::lock_guard<std::mutex> lock(m_recordingsCacheMutex);
    cacheValid = m_recordingsCacheValid;
    recordingsListChanged = recordingsFingerprint != m_recordings_fingerprint;
    fullRefreshDue = now - m_lastRecordingsFullRefresh >= RECORDINGS_FULL_REFRESH_SECONDS;
  }

  std::vector<kodi::addon::PVRTimer> timers;
  BuildTimers(listDoc, timers);

  std::vector<kodi::addon::PVRRecording> recordings;
  size_t recordingsContent = 0;
  std::optional<uint64_t> finishedRecordingsSeconds;
  const bool rebuildRecordings = force || !cacheValid || recordingsListChanged || fullRefreshDue;
  if (rebuildRecordings)
  {
    std::string contentSignature;
    std::vector<int> recordingGroups;
    std::map<int, std::string> recordingGroupTitles;

    for (const auto& entry : listDoc)
    {
      if (entry.contains("recordingGroup") && entry["recordingGroup"].is_number_integer())
      {
        const int recordingGroup = entry["recordingGroup"].get<int>();
        kodi::Log(ADDON_LOG_DEBUG, "[%s] found group: %i;", __FUNCTION__, recordingGroup);
        if (std::find(recordingGroups.begin(), recordingGroups.end(), recordingGroup) ==
            recordingGroups.end())
          recordingGroups.emplace_back(recordingGroup);
        if (entry.contains("title") && entry["title"].is_string())
          recordingGroupTitles.emplace(recordingGroup, entry["title"].get<std::string>());
        continue;
      }

      const std::string status = GetStatus(entry);
      if (status != "FINISHED" && status != "RECORDING")
        continue;
      if (IsLocked(entry))
      {
        kodi::Log(ADDON_LOG_DEBUG, "[%s] Skip locked recording", __FUNCTION__);
        continue;
      }
      contentSignature += entry.dump() + ';';
      recordings.emplace_back(ParseRecordingEntry(entry));
    }

    for (size_t first = 0; first < recordingGroups.size();
         first += RECORDING_GROUPS_PARALLEL_REQUESTS)
    {
      const size_t last =
          std::min(first + RECORDING_GROUPS_PARALLEL_REQUESTS, recordingGroups.size());
      std::vector<std::pair<int, std::future<std::string>>> requests;
      for (size_t i = first; i < last; ++i)
      {
        const std::string url = "https://recording.waipu.tv/api/recordings?recordingGroup=" +
                                std::to_string(recordingGroups[i]);
        requests.emplace_back(recordingGroups[i],
                              std::async(std::launch::async, [this, url]()
                                         { return HttpGet(url, RECORDINGS_ACCEPT_HEADER); }));
      }

      for (auto& [recordingGroup, request] : requests)
      {
        const std::string groupJSON = request.get();
        const auto groupTitle = recordingGroupTitles.find(recordingGroup);
        const std::string folder =
            groupTitle != recordingGroupTitles.end() ? groupTitle->second : std::string();
        kodi::Log(ADDON_LOG_DEBUG, "[recordings] %s", groupJSON.c_str());

        nlohmann::json groupDoc;
        try
        {
          groupDoc = nlohmann::json::parse(groupJSON);
        }
        catch (const nlohmann::json::parse_error&)
        {
          // keep the previous cache, a partial list would make kodi drop recordings
          kodi::Log(ADDON_LOG_ERROR, "[%s] ERROR: error while parsing recording group",
                    __FUNCTION__);
          return false;
        }

        for (const auto& entry : groupDoc)
        {
          const std::string status = GetStatus(entry);
          if (status != "FINISHED" && status != "RECORDING")
            continue;
          if (IsLocked(entry))
          {
            kodi::Log(ADDON_LOG_DEBUG, "[%s] Skip locked recording", __FUNCTION__);
            continue;
          }
          contentSignature += entry.dump() + ';';
          recordings.emplace_back(ParseRecordingEntry(entry, folder));
        }
      }
    }
    recordingsContent = std::hash<std::string>{}(contentSignature);

    for (auto it = m_recordingDetails.begin(); it != m_recordingDetails.end();)
    {
      const bool exists = std::any_of(recordings.begin(), recordings.end(),
                                      [&it](const kodi::addon::PVRRecording& recording)
                                      { return recording.GetRecordingId() == it->first; });
      it = exists ? std::next(it) : m_recordingDetails.erase(it);
    }

    const std::string summaryJSON =
        HttpGet("https://recording.waipu.tv/api/recordings/summary",
                {{"Accept", "application/vnd.waipu.recording-summary-v2+json"}});
    kodi::Log(ADDON_LOG_DEBUG, "[recordings summary] %s", summaryJSON.c_str());
    try
    {
      const nlohmann::json summaryDoc = nlohmann::json::parse(summaryJSON);
      if (summaryDoc.contains("finishedRecordingsSeconds") &&
          summaryDoc["finishedRecordingsSeconds"].is_number_unsigned())
        finishedRecordingsSeconds = summaryDoc["finishedRecordingsSeconds"].get<uint64_t>();
      if (summaryDoc.contains("availableRecordingHours") &&
          summaryDoc["availableRecordingHours"].is_number_integer())
        m_backend_hours_recording = summaryDoc["availableRecordingHours"].get<int>();
    }
    catch (const nlohmann::json::parse_error&)
    {
    }
  }

  bool recordingsChanged = false;
  bool timersChanged = false;
  {
    std::lock_guard<std::mutex> lock(m_recordingsCacheMutex);
    if (rebuildRecordings)
    {
      recordingsChanged =
          force || !m_recordingsCacheValid || recordingsContent != m_recordingsContent;
      UpdateCachedPositions(recordings);
      m_cachedRecordings = std::move(recordings);
      m_recordings_fingerprint = recordingsFingerprint;
      m_recordingsContent = recordingsContent;
      m_lastRecordingsFullRefresh = now;
      // also when it dropped to 0 because all recordings were deleted
      if (finishedRecordingsSeconds)
        m_finishedRecordingsSeconds = *finishedRecordingsSeconds;
    }
    timersChanged = force || !m_recordingsCacheValid || timersFingerprint != m_timersFingerprint;
    m_cachedTimers = std::move(timers);
    m_timersFingerprint = timersFingerprint;
    m_recordingsCacheValid = true;
    m_lastRecordingsRefresh = now;
  }

  kodi::Log(ADDON_LOG_DEBUG, "[%s] done (rebuild: %d, recordings changed: %d, timers changed: %d)",
            __FUNCTION__, rebuildRecordings, recordingsChanged, timersChanged);

  if (notifyKodi)
  {
    if (recordingsChanged)
      kodi::addon::CInstancePVRClient::TriggerRecordingUpdate();
    if (timersChanged)
      kodi::addon::CInstancePVRClient::TriggerTimerUpdate();
  }
  return true;
}

void WaipuData::RequestRecordingsRefresh(bool force)
{
  {
    std::lock_guard<std::mutex> lock(m_recordingsThreadMutex);
    m_recordingsRefreshRequested = true;
    m_recordingsRefreshForced = m_recordingsRefreshForced || force;
  }
  m_recordingsThreadCv.notify_one();
}

void WaipuData::RecordingsThread()
{
  while (true)
  {
    bool requested;
    bool forced;
    {
      std::unique_lock<std::mutex> lock(m_recordingsThreadMutex);
      m_recordingsThreadCv.wait_for(
          lock, RECORDINGS_REFRESH_INTERVAL,
          [this] { return !m_recordingsThreadRunning.load() || m_recordingsRefreshRequested; });
      if (!m_recordingsThreadRunning)
        return;
      requested = m_recordingsRefreshRequested;
      forced = m_recordingsRefreshForced;
      m_recordingsRefreshRequested = false;
      m_recordingsRefreshForced = false;
    }

    if (!IsConnected())
      continue;

    if (requested && !forced)
    {
      std::lock_guard<std::mutex> lock(m_recordingsCacheMutex);
      if (m_recordingsCacheValid &&
          std::time(nullptr) - m_lastRecordingsRefresh < RECORDINGS_MIN_REFRESH_SECONDS)
        continue;
    }

    RefreshRecordings(forced, true);
  }
}

bool WaipuData::EnsureRecordingsCache()
{
  {
    std::lock_guard<std::mutex> lock(m_recordingsCacheMutex);
    if (m_recordingsCacheValid)
      return true;
  }
  return RefreshRecordings(false, false);
}

PVR_ERROR WaipuData::GetRecordings(bool deleted, kodi::addon::PVRRecordingsResultSet& results)
{
  if (!IsConnected())
    return PVR_ERROR_SERVER_ERROR;

  if (!EnsureRecordingsCache())
    return PVR_ERROR_SERVER_ERROR;

  std::vector<kodi::addon::PVRRecording> recordings;
  {
    std::lock_guard<std::mutex> lock(m_recordingsCacheMutex);
    recordings = m_cachedRecordings;
  }
  for (const auto& recording : recordings)
    results.Add(recording);

  return PVR_ERROR_NO_ERROR;
}

std::string WaipuData::GetRecordingURL(const kodi::addon::PVRRecording& recording,
                                       const std::string& protocol)
{
  std::string recording_id = recording.GetRecordingId();
  kodi::Log(ADDON_LOG_DEBUG, "play recording -> %s", recording_id.c_str());

  std::string rec_resp =
      HttpGet("https://recording.waipu.tv/api/recordings/" + recording_id + "/streamingdetails",
              {{"Accept", "application/vnd.waipu.recording-streaming-detail-v4+json"}});
  kodi::Log(ADDON_LOG_DEBUG, "recording resp -> %s", rec_resp.c_str());

  nlohmann::json recordingDoc;
  try
  {
    recordingDoc = nlohmann::json::parse(rec_resp);
  }
  catch (const nlohmann::json::parse_error&)
  {
    kodi::Log(ADDON_LOG_ERROR, "[getRecordingURL] ERROR: error while parsing json");
    return "";
  }
  kodi::Log(ADDON_LOG_DEBUG, "[recording] streams");
  // check if streams there
  if (!recordingDoc.contains("streams") || !recordingDoc["streams"].is_array())
  {
    kodi::Log(ADDON_LOG_ERROR, "[getRecordingURL] ERROR: missing streams");
    return "";
  }

  kodi::Log(ADDON_LOG_DEBUG, "[recordings] size: %i;",
            static_cast<int>(recordingDoc["streams"].size()));

  std::string protocol_fix = protocol == "dash" ? "MPEG_DASH" : "HLS";

  for (const auto& stream : recordingDoc["streams"])
  {
    std::string current_protocol = JsonValue<std::string>(stream, "protocol", "");
    kodi::Log(ADDON_LOG_DEBUG, "[stream] protocol: %s;", current_protocol.c_str());
    if (current_protocol == protocol_fix)
    {
      std::string href = JsonValue<std::string>(stream, "href", "");
      if (href.empty())
      {
        kodi::Log(ADDON_LOG_DEBUG, "[stream] skip stream without href;");
        continue;
      }
      kodi::Log(ADDON_LOG_DEBUG, "[stream] selected href: %s;", href.c_str());
      return href;
    }
  }
  return "";
}

PVR_ERROR WaipuData::DeleteRecording(const kodi::addon::PVRRecording& recording)
{
  if (!IsConnected())
    return PVR_ERROR_FAILED;

  std::string recording_id = recording.GetRecordingId();
  // {"ids":["1310978347"]}
  std::string request_data = "{\"ids\":[\"" + recording_id + "\"]}";
  kodi::Log(ADDON_LOG_DEBUG, "[delete recording] req: %s;", request_data.c_str());
  std::string deleted =
      HttpDelete("https://recording.waipu.tv/api/recordings", request_data,
                 {{"Content-Type", "application/vnd.waipu.recording-ids-v4+json"}});
  kodi::Log(ADDON_LOG_DEBUG, "[delete recording] response: %s;", deleted.c_str());
  {
    std::lock_guard<std::mutex> lock(m_recordingsCacheMutex);
    m_cachedRecordings.erase(std::remove_if(m_cachedRecordings.begin(), m_cachedRecordings.end(),
                                            [&recording_id](const kodi::addon::PVRRecording& cached)
                                            { return cached.GetRecordingId() == recording_id; }),
                             m_cachedRecordings.end());
  }
  kodi::addon::CInstancePVRClient::TriggerRecordingUpdate();
  RequestRecordingsRefresh(true);
  return PVR_ERROR_NO_ERROR;
}

PVR_ERROR WaipuData::GetRecordingStreamProperties(
    const kodi::addon::PVRRecording& recording,
    std::vector<kodi::addon::PVRStreamProperty>& properties)
{
  kodi::Log(ADDON_LOG_DEBUG, "[recordings] play it...");
  LoadChannelData();

  std::string protocol = m_protocol;
  if (protocol == "auto")
    protocol = "dash"; //fallback to dash

  std::string strUrl = GetRecordingURL(recording, protocol);
  if (strUrl.empty())
  {
    return PVR_ERROR_FAILED;
  }

  SetStreamProperties(properties, strUrl, true, true, protocol);

  return PVR_ERROR_NO_ERROR;
}

void WaipuData::AddTimerType(std::vector<kodi::addon::PVRTimerType>& types, int id, int attributes)
{
  kodi::addon::PVRTimerType type;
  type.SetId(static_cast<unsigned int>(id));
  type.SetAttributes(static_cast<unsigned int>(attributes));
  types.emplace_back(type);
}

PVR_ERROR WaipuData::GetTimerTypes(std::vector<kodi::addon::PVRTimerType>& types)
{
  AddTimerType(types, 1, PVR_TIMER_TYPE_REQUIRES_EPG_TAG_ON_CREATE);
  AddTimerType(types, 2,
               PVR_TIMER_TYPE_REQUIRES_EPG_SERIES_ON_CREATE | PVR_TIMER_TYPE_IS_REPEATING);

  return PVR_ERROR_NO_ERROR;
}

PVR_ERROR WaipuData::GetTimersAmount(int& amount)
{
  if (!IsConnected())
    return PVR_ERROR_SERVER_ERROR;

  std::lock_guard<std::mutex> lock(m_recordingsCacheMutex);
  amount = static_cast<int>(std::count_if(m_cachedTimers.begin(), m_cachedTimers.end(),
                                          [](const kodi::addon::PVRTimer& timer)
                                          { return timer.GetTimerType() == 1; }));
  return PVR_ERROR_NO_ERROR;
}

void WaipuData::BuildTimers(const nlohmann::json& list, std::vector<kodi::addon::PVRTimer>& timers)
{
  kodi::Log(ADDON_LOG_DEBUG, "[timers] size: %i;", list.size());

  std::vector<int> timerGroups;

  for (const auto& timer : list)
  {
    // skip if missing epgdata
    if (!timer.contains("status") || !timer.contains("stationId") || !timer.contains("title"))
    {
      kodi::Log(ADDON_LOG_DEBUG, "[timers] Skip due to missing status/station/title");
      continue;
    }

    // skip not FINISHED entries
    std::string status = timer["status"].get<std::string>();
    if (status != "SCHEDULED" && status != "RECORDING")
      continue;

    // new tag
    kodi::addon::PVRTimer tag;

    if (status == "SCHEDULED")
    {
      tag.SetState(PVR_TIMER_STATE_SCHEDULED);
    }
    else if (status == "RECORDING")
    {
      tag.SetState(PVR_TIMER_STATE_RECORDING);
    }
    tag.SetLifetime(0);

    // set recording title
    std::string rec_title = timer["title"].get<std::string>();
    kodi::Log(ADDON_LOG_DEBUG, "[timers] Add: %s;", rec_title.c_str());
    tag.SetTitle(rec_title);

    int tag_channel = PVR_CHANNEL_INVALID_UID;
    // channelid
    if (timer.contains("stationId") && !timer["stationId"].is_null())
    {
      std::string station_id = timer["stationId"].get<std::string>();

      // workaround: transform Station ID to uppercase, since old API (for recordings/timers) needs this
      std::transform(station_id.begin(), station_id.end(), station_id.begin(), ::toupper);

      for (const auto& [key, channel] : m_channels)
      {
        if (channel.waipuID != station_id)
          continue;
        tag_channel = channel.iUniqueId;
        tag.SetClientChannelUid(tag_channel);
        break;
      }
    }

    if (timer.contains("recordingGroup"))
    {

      int group = timer["recordingGroup"].get<int>();
      tag.SetRecordingGroup(group);
      if (std::find(timerGroups.begin(), timerGroups.end(), group) == timerGroups.end())
      {
        // add group
        kodi::addon::PVRTimer tagGroup;
        tagGroup.SetTimerType(2);
        tagGroup.SetTitle(rec_title);
        tagGroup.SetClientIndex(group);
        tagGroup.SetClientChannelUid(tag_channel);
        tag.SetRecordingGroup(group);
        kodi::Log(ADDON_LOG_DEBUG, "[add timer group] group: %i;", group);

        timers.emplace_back(tagGroup);
        timerGroups.emplace_back(group);
      }
    }

    tag.SetTimerType(1);

    // set recording id
    std::string rec_id = timer["id"].get<std::string>();
    tag.SetClientIndex(Utils::StringToInt(rec_id, 0));
    tag.SetEPGUid(Utils::StringToInt(rec_id, 0));

    // get recording time
    time_t epgStartTime = 0;
    if (timer.contains("epgStartTime") && !timer["epgStartTime"].is_null())
    {
      epgStartTime = Utils::StringToTime(timer["epgStartTime"].get<std::string>());
      tag.SetStartTime(epgStartTime);
    }
    if (epgStartTime > 0 && timer.contains("durationSeconds") &&
        !timer["durationSeconds"].is_null())
    {
      int durationSeconds = timer["durationSeconds"].get<int>();
      tag.SetEndTime(epgStartTime + durationSeconds);
    }

    // get plot
    //if (epgData.HasMember("description") && !epgData["description"].IsNull())
    //{
    //  std::string rec_plot = epgData["description"].GetString();
    //  tag.SetSummary(rec_plot);
    //}

    // epg mapping
    if (timer.contains("programId") && !timer["programId"].is_null())
    {
      std::string epg_id = timer["programId"].get<std::string>();
      int dirtyID = Utils::GetIDDirty(epg_id);
      tag.SetEPGUid(dirtyID);
    }

    timers.emplace_back(tag);
  }
}

PVR_ERROR WaipuData::GetTimers(kodi::addon::PVRTimersResultSet& results)
{
  if (!IsConnected())
    return PVR_ERROR_SERVER_ERROR;

  if (!EnsureRecordingsCache())
    return PVR_ERROR_SERVER_ERROR;

  std::vector<kodi::addon::PVRTimer> timers;
  {
    std::lock_guard<std::mutex> lock(m_recordingsCacheMutex);
    timers = m_cachedTimers;
  }
  for (const auto& timer : timers)
    results.Add(timer);

  return PVR_ERROR_NO_ERROR;
}

PVR_ERROR WaipuData::DeleteTimer(const kodi::addon::PVRTimer& timer, bool forceDelete)
{
  if (!IsConnected())
    return PVR_ERROR_FAILED;

  if (timer.GetTimerType() == 1)
  {
    // single tag
    int timer_id = timer.GetClientIndex();
    std::string request_data = "{\"ids\":[\"" + std::to_string(timer_id) + "\"]}";
    kodi::Log(ADDON_LOG_DEBUG, "[delete single timer] req: %s;", request_data.c_str());
    std::string deleted =
        HttpDelete("https://recording.waipu.tv/api/recordings", request_data,
                   {{"Content-Type", "application/vnd.waipu.recording-ids-v4+json"}});
    kodi::Log(ADDON_LOG_DEBUG, "[delete single timer] response: %s;", deleted.c_str());
    kodi::QueueNotification(QUEUE_INFO, "Recording", "Recording Deleted");
    RequestRecordingsRefresh(true);
    return PVR_ERROR_NO_ERROR;
  }
  else
  {
    // delete record series
    int groupID = timer.GetClientIndex();
    std::string request_data = "{\"serialRecordings\":[{\"id\":" + std::to_string(groupID) +
                               ",\"deleteFutureRecordings\":true,\"deleteFinishedRecordings\":"
                               "false,\"deleteRunningRecordings\":false}]}";
    kodi::Log(ADDON_LOG_DEBUG, "[delete multi timer] req (group: %i): %s;", groupID,
              request_data.c_str());
    std::string deleted =
        HttpPost("https://recording-scheduler.waipu.tv/api/delete-requests", request_data,
                 {{"Content-Type",
                   "application/vnd.waipu.recording-scheduler-delete-serial-recordings-v1+json"}});
    kodi::Log(ADDON_LOG_DEBUG, "[delete multi timer] response: %s;", deleted.c_str());
    kodi::QueueNotification(QUEUE_INFO, "Recording", "Rule Deleted");
    RequestRecordingsRefresh(true);
    return PVR_ERROR_NO_ERROR;
  }
}

PVR_ERROR WaipuData::AddTimer(const kodi::addon::PVRTimer& timer)
{
  // we currently only support epg based
  if (timer.GetEPGUid() <= EPG_TAG_INVALID_UID)
    return PVR_ERROR_REJECTED;

  if (!IsConnected())
    return PVR_ERROR_FAILED;

  // Get UUID from SeriesLink - workaround: better save UUID somewhere else
  const std::string series_link = timer.GetSeriesLink().c_str();
  kodi::Log(ADDON_LOG_DEBUG, "[add timer] Series Link: %s", series_link.c_str());
  std::vector<std::string> urlsplit;
  urlsplit = kodi::tools::StringUtils::Split(series_link, "/");
  const std::string programId = urlsplit.back();
  kodi::Log(ADDON_LOG_DEBUG, "[add timer] ProgramId: %s", programId.c_str());

  std::string seriesID = "";
  std::string stationID = "";
  std::string recordingTitle = "";
  bool seriesRecording = false;

  std::string jsonTimer = HttpGet("https://epg-cache.waipu.tv/api/programs/" + programId);

  nlohmann::json timerDoc;
  try
  {
    timerDoc = nlohmann::json::parse(jsonTimer);
    if (timerDoc.contains("series") && timerDoc["series"].contains("id") &&
        timerDoc["series"]["id"].is_string())
    {
      seriesID = timerDoc["series"]["id"].get<std::string>();
    }

    if (timerDoc.contains("stationId") && timerDoc["stationId"].is_string())
    {
      stationID = timerDoc["stationId"].get<std::string>();
      // we get the statioID in lower, but need uppercase for recording
      std::transform(stationID.begin(), stationID.end(), stationID.begin(), ::toupper);
    }

    if (timerDoc.contains("textContent") && timerDoc["textContent"].contains("title") &&
        timerDoc["textContent"]["title"].is_string())
    {
      recordingTitle = timerDoc["textContent"]["title"].get<std::string>();
    }
  }
  catch (const nlohmann::json::parse_error&)
  {
  }

  // it is a tv show - ask user whether to record all episodes
  if (!seriesID.empty() && !stationID.empty() && !recordingTitle.empty())
  {
    bool bCanceled = false;
    seriesRecording = kodi::gui::dialogs::YesNo::ShowAndGetInput(
        kodi::addon::GetLocalizedString(30058), // header
        kodi::addon::GetLocalizedString(30059), "", "", bCanceled,
        kodi::addon::GetLocalizedString(30060), // false label
        kodi::addon::GetLocalizedString(30061)); // true label
    kodi::Log(ADDON_LOG_DEBUG,
              "[add timer] Selected recording type: %d (1 == all episodes, -1 == canceled)",
              bCanceled ? -1 : (int)seriesRecording);
    if (bCanceled)
    {
      kodi::Log(ADDON_LOG_DEBUG,
                "[add timer] User canceled recording dialog, no recording created.");
      return PVR_ERROR_NO_ERROR;
    }
  }

  if (seriesRecording)
  {
    // series recording
    kodi::Log(ADDON_LOG_DEBUG, "[add timer] Record all episodes/series;");
    const std::string postData = "{\"channel\":\"" + stationID + "\",\"title\":\"" +
                                 recordingTitle + "\",\"seriesId\":\"" + seriesID + "\"}";
    const std::string recordResp =
        HttpPost("https://recording-scheduler.waipu.tv/api/serials", postData,
                 {{"Content-Type", "application/vnd.waipu.recording-scheduler-serials-v1+json"}});
    kodi::Log(ADDON_LOG_DEBUG, "[add timer] record all episodes response: %s;", recordResp.c_str());
  }
  else
  {
    // record single element
    kodi::Log(ADDON_LOG_DEBUG, "[add timer] Record single tag;");
    // {"programId":"_1051966761","channelId":"PRO7","startTime":"2019-02-03T18:05:00.000Z","stopTime":"2019-02-03T19:15:00.000Z"}
    const std::string postData = "{\"programId\":\"" + programId + "\"}";
    const std::string recordResp =
        HttpPost("https://recording.waipu.tv/api/recordings", postData,
                 {{"Content-Type", "application/vnd.waipu.recording-create-v4+json"}});
    kodi::Log(ADDON_LOG_DEBUG, "[add timer] single response: %s;", recordResp.c_str());
  }
  kodi::QueueNotification(QUEUE_INFO, "Recording", "Recording Created");
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  RequestRecordingsRefresh(true);

  return PVR_ERROR_NO_ERROR;
}

WaipuData::~WaipuData()
{
  m_lruChannels.Save(Utils::GetFilePath("lru_channels.json"));

  m_loginThreadRunning = false;
  m_loginCv.notify_one();
  if (m_loginThread.joinable())
    m_loginThread.join();

  m_queue_epgtag_tasks.shutdown();
  if (m_EPGTaskThread.joinable())
    m_EPGTaskThread.join();

  {
    std::lock_guard<std::mutex> lock(m_recordingsThreadMutex);
    m_recordingsThreadRunning = false;
  }
  m_recordingsThreadCv.notify_one();
  if (m_recordingsThread.joinable())
    m_recordingsThread.join();

  m_queue_position_tasks.shutdown();
  if (m_positionTaskThread.joinable())
    m_positionTaskThread.join();
}

ADDON_STATUS WaipuData::Create()
{
  kodi::Log(ADDON_LOG_DEBUG, "%s - Creating the waipu.tv PVR add-on", __FUNCTION__);

  // set User-Agent
  std::string ua = kodi::network::GetUserAgent();
  // use our replace, since kodi utils replaces all occurrences
  WAIPU_USER_AGENT =
      Utils::Replace(ua, " ", std::string(" pvr.waipu/").append(STR(IPTV_VERSION)).append(" "));

  ReadSettings();

  m_lruChannels.Load(Utils::GetFilePath("lru_channels.json"));

  if (m_provider == WAIPU_PROVIDER_WAIPU && (m_username.empty() || m_password.empty()))
  {
    kodi::QueueNotification(QUEUE_ERROR, "", kodi::addon::GetLocalizedString(30033));
    return ADDON_STATUS_NEED_SETTINGS;
  }

  m_loginThreadRunning = true;
  m_loginThread = std::thread([&] { LoginThread(); });

  m_EPGTaskThread = std::thread([&] { EPGTaskThread(); });

  m_recordingsThreadRunning = true;
  m_recordingsThread = std::thread([&] { RecordingsThread(); });
  m_positionTaskThread = std::thread([&] { PositionTaskThread(); });

  kodi::addon::CInstancePVRClient::ConnectionStateChange("Initializing",
                                                         PVR_CONNECTION_STATE_CONNECTING, "");

  return ADDON_STATUS_OK;
}

int WaipuData::GetRecordingHours() const
{
  const int backendHours = m_backend_hours_recording;
  return backendHours > 0 ? backendHours : m_account_hours_recording;
}

PVR_ERROR WaipuData::GetDriveSpace(uint64_t& total, uint64_t& used)
{
  if (!IsConnected())
    return PVR_ERROR_SERVER_ERROR;

  // Kodi expects KiB, one recording hour is shown as 1 GiB
  const uint64_t hours = static_cast<uint64_t>(GetRecordingHours());
  total = hours * 1024 * 1024;
  used = m_finishedRecordingsSeconds * 1024 * 1024 / 3600;

  // Recordings may run past the quota. Kodi computes free = total - used, which must not wrap.
  if (total == 0 && used > 0)
    total = used;
  used = std::min(used, total);

  return PVR_ERROR_NO_ERROR;
}

PVR_ERROR WaipuData::OnSystemWake()
{
  m_accessToken = JWT();
  m_deviceCapabilitiesToken = JWT();
  m_nextLoginAttempt = 0;
  m_login_status = WAIPU_LOGIN_STATUS::UNKNOWN;

  return PVR_ERROR_NO_ERROR;
}

void WaipuData::UpdateCachedPositions(const std::vector<kodi::addon::PVRRecording>& recordings)
{
  // called with m_recordingsCacheMutex held
  std::unordered_map<std::string, RecordingPosition> positions;
  for (const auto& recording : recordings)
  {
    // the list only provides a percentage, an exact position is fetched on first access
    RecordingPosition position;
    position.position = std::max(recording.GetLastPlayedPosition(), 0);

    const auto cached = m_positions.find(recording.GetRecordingId());
    if (cached != m_positions.end() && cached->second.exact)
    {
      // keep the exact position unless it was changed on another device
      const int tolerance = std::max(60, recording.GetDuration() / 100 + 1);
      if (std::abs(cached->second.position - position.position) <= tolerance)
        position = cached->second;
    }
    positions.emplace(recording.GetRecordingId(), position);
  }
  m_positions = std::move(positions);
}

void WaipuData::StoreRecordingPosition(const std::string& recordingId, int position)
{
  std::lock_guard<std::mutex> lock(m_recordingsCacheMutex);
  RecordingPosition& cached = m_positions[recordingId];
  cached.position = position;
  cached.exact = true;
  cached.checked = std::time(nullptr);
}

bool WaipuData::FetchRecordingPosition(const std::string& recordingId, int& position)
{
  std::string responseJSON =
      HttpGet("https://stream-position.waipu.tv/api/stream-positions/" + recordingId,
              {{"Content-Type", "application/json"}}, true);

  // body: {"type":"stream-position/not-found","title":"Stream Position Not Found","status":404,"...
  if (responseJSON.find("\"type\":\"stream-position/not-found\"") != std::string::npos &&
      responseJSON.find("\"status\":404") != std::string::npos)
  {
    kodi::Log(ADDON_LOG_DEBUG, "%s - No StreamPosition stored on backend - start from beginning.",
              __FUNCTION__);
    position = 0;
    return true;
  }

  if (responseJSON.empty())
  {
    kodi::Log(ADDON_LOG_DEBUG, "%s - Empty StreamPosition retrieved - start from beginning.",
              __FUNCTION__);
    position = 0;
    return true;
  }

  kodi::Log(ADDON_LOG_DEBUG, "%s - Response: %s", __FUNCTION__, responseJSON.c_str());

  nlohmann::json recordingPosDoc;
  try
  {
    recordingPosDoc = nlohmann::json::parse(responseJSON);
  }
  catch (const nlohmann::json::parse_error&)
  {
    kodi::Log(ADDON_LOG_ERROR, "[%s] ERROR: Parsing StreamPosition JSON", __FUNCTION__);
    return false;
  }
  // {"streamId":"1036499352","position":5040,"changed":"2024-06-21T17:54:52.000+00:00"}
  position = 0;
  if (recordingPosDoc.contains("position") && recordingPosDoc["position"].is_number_integer())
    position = recordingPosDoc["position"].get<int>();

  return true;
}

void WaipuData::PositionTaskThread()
{
  while (true)
  {
    const std::optional<std::string> recordingId = m_queue_position_tasks.pop();
    if (!recordingId)
      return;

    int position = 0;
    const bool fetched = IsConnected() && FetchRecordingPosition(*recordingId, position);

    std::lock_guard<std::mutex> lock(m_recordingsCacheMutex);
    m_pendingPositions.erase(*recordingId);
    const auto cached = m_positions.find(*recordingId);
    if (cached == m_positions.end())
      continue;
    cached->second.checked = std::time(nullptr);
    if (fetched)
    {
      cached->second.position = position;
      cached->second.exact = true;
    }
  }
}

PVR_ERROR WaipuData::GetRecordingLastPlayedPosition(const kodi::addon::PVRRecording& recording,
                                                    int& position)
{
  if (!IsConnected())
    return PVR_ERROR_FAILED;

  const std::string recordingId = recording.GetRecordingId();
  {
    // kodi calls this on its GUI thread for every visible list item: answer from the cache and
    // refresh outdated positions in the background
    std::lock_guard<std::mutex> lock(m_recordingsCacheMutex);
    const auto cached = m_positions.find(recordingId);
    if (cached != m_positions.end())
    {
      position = cached->second.position;
      if (std::time(nullptr) - cached->second.checked > RECORDING_POSITION_MAX_AGE_SECONDS &&
          m_pendingPositions.insert(recordingId).second)
        m_queue_position_tasks.push(recordingId);
      return PVR_ERROR_NO_ERROR;
    }
  }

  if (!FetchRecordingPosition(recordingId, position))
    return PVR_ERROR_SERVER_ERROR;
  StoreRecordingPosition(recordingId, position);
  return PVR_ERROR_NO_ERROR;
}

PVR_ERROR WaipuData::SetRecordingLastPlayedPosition(const kodi::addon::PVRRecording& recording,
                                                    int lastplayedposition)
{
  if (!IsConnected())
    return PVR_ERROR_FAILED;

  if (lastplayedposition == -1)
    lastplayedposition = 0;

  std::string request_data = "{\"position\":" + std::to_string(lastplayedposition) + "}";
  std::string response = HttpRequest(
      "PUT", "https://stream-position.waipu.tv/api/stream-positions/" + recording.GetRecordingId(),
      request_data, {{"Content-Type", "application/vnd.waipu.stream-position-request.v1+json"}});
  kodi::Log(ADDON_LOG_DEBUG, "%s - Response: %s", __FUNCTION__, response.c_str());

  StoreRecordingPosition(recording.GetRecordingId(), lastplayedposition);

  return PVR_ERROR_NO_ERROR;
}

ADDONCREATOR(WaipuData)
