#pragma once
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

#include "Curl.h"
#include "HLSAllowlist.h"
#include "JWT.h"
#include "LRUChannels.h"
#include "SynchronizedQueue.h"
#include "categories.h"
#include "kodi/Network.h"
#include "kodi/addon-instance/PVR.h"

#include <atomic>
#include <condition_variable>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

#include <nlohmann/json.hpp>

// User Agent for HTTP Requests
static std::string WAIPU_USER_AGENT = "Kodi/pvr.waipu - UA will be initialized on start";
static const int WAIPU_LOGIN_FAILED_LOCK_LIMIT = 3;

enum WAIPU_PROVIDER
{
  WAIPU_PROVIDER_WAIPU = 0,
  WAIPU_PROVIDER_WAIPU_DEVICE = 2
};

enum WAIPU_CHANNEL_IMPORT_FILTER
{
  CHANNEL_FILTER_ALL_VISIBLE = 0,
  CHANNEL_FILTER_ALL = 1,
  CHANNEL_FILTER_FAVOURITES = 2,
  CHANNEL_FILTER_LIVE = 3,
  CHANNEL_FILTER_NONE = 4,
};

enum class WAIPU_LOGIN_STATUS
{
  OK,
  INVALID_CREDENTIALS,
  NO_NETWORK,
  UNKNOWN
};

static const unsigned int EPG_TAG_FLAG_IS_RECORDABLE_WAIPU = (1 << 28);
static const unsigned int EPG_TAG_FLAG_INSTANT_RESTART_ALLOWED_WAIPU = (1 << 29);

class ATTR_DLL_LOCAL WaipuData : public kodi::addon::CAddonBase,
                                 public kodi::addon::CInstancePVRClient
{
public:
  WaipuData() = default;
  WaipuData(const WaipuData&) = delete;
  WaipuData(WaipuData&&) = delete;
  ~WaipuData();

  WaipuData& operator=(const WaipuData&) = delete;
  WaipuData& operator=(WaipuData&&) = delete;

  ADDON_STATUS Create() override;
  ADDON_STATUS SetSetting(const std::string& settingName,
                          const kodi::addon::CSettingValue& settingValue) override;

  PVR_ERROR GetCapabilities(kodi::addon::PVRCapabilities& capabilities) override;
  PVR_ERROR GetBackendName(std::string& name) override;
  PVR_ERROR GetBackendVersion(std::string& version) override;

  PVR_ERROR GetChannelsAmount(int& amount) override;
  PVR_ERROR GetChannels(bool radio, kodi::addon::PVRChannelsResultSet& results) override;

  PVR_ERROR GetChannelGroupsAmount(int& amount) override;
  PVR_ERROR GetChannelGroups(bool radio, kodi::addon::PVRChannelGroupsResultSet& results) override;
  PVR_ERROR GetChannelGroupMembers(const kodi::addon::PVRChannelGroup& group,
                                   kodi::addon::PVRChannelGroupMembersResultSet& results) override;
  PVR_ERROR GetChannelStreamProperties(
      const kodi::addon::PVRChannel& channel,
      PVR_SOURCE source,
      std::vector<kodi::addon::PVRStreamProperty>& properties) override;

  PVR_ERROR GetEPGForChannel(int channelUid,
                             time_t start,
                             time_t end,
                             kodi::addon::PVREPGTagsResultSet& results) override;
  kodi::addon::PVREPGTag ParseEPGTagEntry(const nlohmann::json& tagEntry,
                                          const int kodiChanneliUniqueId,
                                          const std::string waipuChannelID,
                                          const bool reSchedule);
  PVR_ERROR IsEPGTagRecordable(const kodi::addon::PVREPGTag& tag, bool& isRecordable) override;
  PVR_ERROR IsEPGTagPlayable(const kodi::addon::PVREPGTag& tag, bool& isPlayable) override;
  std::string GetEPGTagStreamURL(const kodi::addon::PVREPGTag& tag, const std::string& protocol);
  PVR_ERROR GetEPGTagStreamProperties(
      const kodi::addon::PVREPGTag& tag,
      std::vector<kodi::addon::PVRStreamProperty>& properties) override;

  PVR_ERROR GetRecordingsAmount(bool deleted, int& amount) override;
  kodi::addon::PVRRecording ParseRecordingEntry(const nlohmann::json& recordingEntry,
                                                const std::string& groupTitle = "");
  PVR_ERROR GetRecordings(bool deleted, kodi::addon::PVRRecordingsResultSet& results) override;
  PVR_ERROR DeleteRecording(const kodi::addon::PVRRecording& recording) override;
  PVR_ERROR GetRecordingStreamProperties(
      const kodi::addon::PVRRecording& recording,
      std::vector<kodi::addon::PVRStreamProperty>& properties) override;

  PVR_ERROR GetTimerTypes(std::vector<kodi::addon::PVRTimerType>& types) override;
  PVR_ERROR GetTimersAmount(int& amount) override;
  PVR_ERROR GetTimers(kodi::addon::PVRTimersResultSet& results) override;
  PVR_ERROR DeleteTimer(const kodi::addon::PVRTimer& timer, bool forceDelete) override;
  PVR_ERROR AddTimer(const kodi::addon::PVRTimer& timer) override;
  PVR_ERROR GetDriveSpace(uint64_t& total, uint64_t& used) override;
  PVR_ERROR OnSystemWake() override;
  PVR_ERROR GetRecordingLastPlayedPosition(const kodi::addon::PVRRecording& recording,
                                           int& position) override;
  PVR_ERROR SetRecordingLastPlayedPosition(const kodi::addon::PVRRecording& recording,
                                           int lastplayedposition) override;

private:
  bool m_isConnected = false;
  bool m_epg_show_preview_images = false;
  bool m_channel_icons_cache = false;
  bool m_live_timeshift_program_start = false;
  std::atomic<bool> m_loginThreadRunning = {false};
  std::mutex m_loginMutex;
  std::condition_variable m_loginCv;
  std::thread m_loginThread;
  void LoginThread();
  std::thread m_EPGTaskThread;
  void EPGTaskThread();
  time_t m_nextLoginAttempt = 0;
  WAIPU_CHANNEL_IMPORT_FILTER m_channel_filter =
      WAIPU_CHANNEL_IMPORT_FILTER::CHANNEL_FILTER_ALL_VISIBLE;

  struct WaipuChannel
  {
    int iUniqueId;
    std::string waipuID; // waipu[id]
    int iChannelNumber; //position
    std::string strChannelName; //waipu[displayName]
    std::string strIconPath; // waipu[links][rel=iconlargehd]
    bool tvfuse; // tvfuse is on demand channel
    bool isFavorite; // channel is marked as favorite
    bool isGoogleVOD;
  };

  struct EPGQueueTask
  {
    std::string epgid;
    std::string waipuChannelID;
    int kodiChannelID;
  };

  struct WaipuChannelGroup
  {
    std::string name;
    std::vector<WaipuChannel> channels;
  };

  static std::mutex mutex;
  std::string m_username;
  std::string m_password;
  std::string m_userhandle = "";
  std::string m_protocol;
  std::string m_device_id;
  int m_first_channel_number = 1;
  SynchronizedQueue<EPGQueueTask> m_queue_epgtag_tasks;
  WAIPU_PROVIDER m_provider = WAIPU_PROVIDER_WAIPU;

  std::unordered_map<int, WaipuChannel> m_channels;
  std::vector<WaipuChannelGroup> m_channelGroups;

  JWT m_accessToken;
  JWT m_refreshToken;
  JWT m_deviceCapabilitiesToken;

  mutable std::shared_mutex m_tokenMutex;

  std::string m_license;
  bool m_recordings_backend_handle_position = false;
  int m_login_failed_counter = 0;
  time_t m_login_failed_locktime = 0;
  bool m_account_replay_allowed = false;
  int m_account_hours_recording = 0;
  std::atomic<int> m_backend_hours_recording{0};
  std::atomic<uint64_t> m_finishedRecordingsSeconds{0};
  std::atomic<WAIPU_LOGIN_STATUS> m_login_status{WAIPU_LOGIN_STATUS::UNKNOWN};
  HLSAllowlist m_hls_allowlist;
  Categories m_categories;
  LRUChannels m_lruChannels;
  time_t m_lastUpdate = 0;

  void ReadSettings();
  bool ParseAccessToken();
  std::string GetAccessToken() const;

  void AddTimerType(std::vector<kodi::addon::PVRTimerType>& types, int id, int attributes);

  // Recordings and timers are served from a cache that RecordingsThread() refreshes in the
  // background. Kodi holds its recordings lock while it calls GetRecordings(), so network
  // requests there block Kodi's GUI.
  struct RecordingPosition
  {
    int position = 0;
    bool exact = false; // from the stream position API, not derived from a percentage
    time_t checked = 0;
  };
  struct RecordingDetails
  {
    std::string plot;
    int year = 0;
    time_t stopTime = 0;
  };

  bool RefreshRecordings(bool force, bool notifyKodi);
  bool DoRefreshRecordings(bool force, bool notifyKodi);
  bool EnsureRecordingsCache();
  void RequestRecordingsRefresh(bool force);
  void RecordingsThread();
  void BuildTimers(const nlohmann::json& list, std::vector<kodi::addon::PVRTimer>& timers);
  void UpdateCachedPositions(const std::vector<kodi::addon::PVRRecording>& recordings);
  void StoreRecordingPosition(const std::string& recordingId, int position);
  bool FetchRecordingPosition(const std::string& recordingId, int& position);
  void PositionTaskThread();

  std::thread m_recordingsThread;
  std::mutex m_recordingsThreadMutex;
  std::condition_variable m_recordingsThreadCv;
  std::atomic<bool> m_recordingsThreadRunning{false};
  bool m_recordingsRefreshRequested = false;
  bool m_recordingsRefreshForced = false;

  // serializes refreshes; m_recordingDetails is only used while holding it
  std::mutex m_recordingsRefreshMutex;
  std::unordered_map<std::string, RecordingDetails> m_recordingDetails;

  std::mutex m_recordingsCacheMutex;
  bool m_recordingsCacheValid = false;
  std::vector<kodi::addon::PVRRecording> m_cachedRecordings;
  std::vector<kodi::addon::PVRTimer> m_cachedTimers;
  size_t m_recordings_fingerprint = 0;
  size_t m_recordingsContent = 0;
  size_t m_timersFingerprint = 0;
  time_t m_lastRecordingsRefresh = 0;
  time_t m_lastRecordingsFullRefresh = 0;
  std::unordered_map<std::string, RecordingPosition> m_positions;
  std::set<std::string> m_pendingPositions;

  std::thread m_positionTaskThread;
  SynchronizedQueue<std::string> m_queue_position_tasks;

  std::string GetChannelStreamURL(int uniqueId,
                                  const std::string& protocol,
                                  const std::string& startTime,
                                  bool silent = false);
  std::optional<kodi::addon::PVREPGTag> GetCurrentEPGTag(const WaipuChannel& channel);
  std::string GetRecordingURL(const kodi::addon::PVRRecording& recording,
                              const std::string& protocol);
  const std::string& GetLicense();
  const std::map<std::string, std::string> GetOAuthDeviceCode(const std::string& tenant);
  const std::map<std::string, std::string> CheckOAuthState(const std::string& device_code);
  void SetStreamProperties(std::vector<kodi::addon::PVRStreamProperty>& properties,
                           const std::string& url,
                           bool realtime,
                           bool playTimeshiftBuffer,
                           const std::string& protocol);

public:
  std::string HttpGet(const std::string& url,
                      const std::map<std::string, std::string>& headers = {},
                      bool ignoreStatusCode = false);
  std::string HttpDelete(const std::string& url,
                         const std::string& postData,
                         const std::map<std::string, std::string>& headers = {},
                         bool ignoreStatusCode = false);
  std::string HttpPost(const std::string& url,
                       const std::string& postData,
                       const std::map<std::string, std::string>& headers = {},
                       bool ignoreStatusCode = false);
  std::string HttpRequest(const std::string& action,
                          const std::string& url,
                          const std::string& postData,
                          const std::map<std::string, std::string>& headers = {},
                          bool ignoreStatusCode = false);
  std::string HttpRequestToCurl(Curl& curl,
                                const std::string& action,
                                const std::string& url,
                                const std::string& postData,
                                int& statusCode,
                                bool ignoreStatusCode = false);

private:
  bool IsConnected();
  int GetRecordingHours() const;
  WAIPU_LOGIN_STATUS Login();
  WAIPU_LOGIN_STATUS DeviceLogin(const std::string& tenant);
  WAIPU_LOGIN_STATUS OAuthRequest(const std::string& postData);
  bool LoadChannelData();
  bool RefreshDeviceCapabiltiesToken();
};
