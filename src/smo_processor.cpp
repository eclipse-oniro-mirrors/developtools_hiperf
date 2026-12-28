/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#define HILOG_TAG "SmoProcessor"

#include "smo_processor.h"

#include <algorithm>
#include <cinttypes>
#include <cstring>

#include "dfx_elf.h"
#include "string_util.h"

#include "debug_logger.h"
#include "hiperf_hilog.h"
#include "mingw_adapter.h"
#include "utilities.h"

namespace OHOS {
namespace Developtools {
namespace HiPerf {

namespace {
const std::unordered_set<std::string> MERGED_SO_NAMES = {
    "libadlt_app.so",
};
const uint16_t RECORD_HEADER_SIZE = 8;
const uint16_t SMO_MERGE_SO_HEADER_SIZE = 20;

// Read a non-empty NUL-terminated string bounded by [data, data + dataSize).
bool GetBoundedString(const uint8_t* data, size_t dataSize, size_t offset, std::string& value)
{
    if (data == nullptr || offset >= dataSize) {
        return false;
    }
    const char* str = reinterpret_cast<const char*>(data + offset);
    const char* end = static_cast<const char*>(memchr(str, '\0', dataSize - offset));
    if (end == nullptr || end == str) {
        return false;
    }
    value.assign(str, static_cast<size_t>(end - str));
    return true;
}
}

SmoProcessor::SmoProcessor(const std::vector<std::unique_ptr<SymbolsFile>>& symbolsFiles,
                           SymbolManager& symbolManager, const SymbolsFileRegisterFunc& registerFunc)
    : symbolsFiles_(symbolsFiles), symbolManager_(symbolManager), registerFunc_(registerFunc)
{
}

void SmoProcessor::UpdateSmoList(const VirtualThread& thread,
                                 std::vector<std::shared_ptr<DfxElf>>& elfList,
                                 std::vector<std::string>& filePathList)
{
    for (auto& dfxMap : thread.GetMaps()) {
        if (dfxMap == nullptr) {
            HLOGW("skip null map when updating SMO list");
            continue;
        }
        if (MERGED_SO_NAMES.find(dfxMap->name.substr(dfxMap->name.rfind('/') + 1)) != MERGED_SO_NAMES.end() &&
            savedSmoPathList_.find(dfxMap->name) == savedSmoPathList_.end()) {
            auto elf = GetElfByMap(dfxMap);
            if (elf == nullptr) {
                HLOGW("failed to get ELF for SMO file: %s", dfxMap->name.c_str());
                continue;
            }
            filePathList.push_back(dfxMap->name);
            elfList.push_back(elf);
            savedSmoPathList_.insert(dfxMap->name);
        }
    }
}

void SmoProcessor::AppendNullTerminated(std::string& output, const std::string& value)
{
    output.append(value);
    output.push_back('\0');
}

bool SmoProcessor::UpdateProcessSmoInfo(const VirtualThread& thread)
{
    std::vector<std::shared_ptr<DfxElf>> elfList;
    std::vector<std::string> filePathList;
    UpdateSmoList(thread, elfList, filePathList);
    if (elfList.size() == 0) {
        return false;
    }
    SmoHeaderFragment smoHeader = {0, elfList.size()};
    std::vector<SmoMergeSoHeaderFragment> smoMergeSoHeaderList;
    std::vector<AdltMapFragment> adltMapList;
    std::vector<std::string> strtabList;
    std::vector<std::string> soNameList;
    u32 mapOffset = RECORD_HEADER_SIZE + elfList.size() * SMO_MERGE_SO_HEADER_SIZE;
    std::string strtab = "";
    for (size_t i = 0; i < elfList.size(); i++) {
        std::vector<AdltMapInfo> adltMap = elfList[i]->GetAdltMap();
        std::string adltStrtab = elfList[i]->GetAdltStrtab();
        if (!std::is_sorted(adltMap.begin(), adltMap.end(),
            [](AdltMapInfo a, AdltMapInfo b) {return a.pcBegin < b.pcBegin;})) {
            std::sort(adltMap.begin(), adltMap.end(), [](AdltMapInfo a, AdltMapInfo b) {return a.pcBegin < b.pcBegin;});
        }
        smoMergeSoHeaderList.push_back({mapOffset, adltMap.size() * sizeof(AdltMapFragment), 0, adltStrtab.size(), 0});
        for (AdltMapInfo adMap : adltMap) {
            adltMapList.push_back({adMap.pcBegin, adMap.pcEnd, adMap.psodIndex, adMap.nameOffset});
        }
        strtabList.push_back(adltStrtab);
        soNameList.push_back(filePathList[i]);
        mapOffset += adltMap.size() * sizeof(AdltMapFragment);
    }
    for (auto i = 0u; i < strtabList.size(); i++) {
        strtab += strtabList[i];
        smoMergeSoHeaderList[i].strtabOffset = mapOffset;
        mapOffset += strtabList[i].size();
    }
    for (auto i = 0u; i < soNameList.size(); i++) {
        AppendNullTerminated(strtab, soNameList[i]);
        smoMergeSoHeaderList[i].soOffset = mapOffset;
        mapOffset += (soNameList[i].size() + 1);
    }
    PerfRecordSmoDataFragment perfRecordSmoDataFragment = {smoHeader, smoMergeSoHeaderList, adltMapList, strtab};
    PutSmoDataToRecord(perfRecordSmoDataFragment, mapOffset);
    return true;
}

void SmoProcessor::PutSmoDataToRecord(PerfRecordSmoDataFragment& perfRecordSmoDataFragment, u32 mapOffset)
{
    std::vector<uint8_t> binaryData(mapOffset);
    uint8_t* ptr = binaryData.data();
    if (memcpy_s(ptr, mapOffset, &(perfRecordSmoDataFragment.smoHeader),
        sizeof(perfRecordSmoDataFragment.smoHeader)) != 0) {
        HLOGE("memcpy_s return failed in PutSmoDataToRecord with smoHeader");
        return;
    }
    ptr += sizeof(SmoHeaderFragment);
    for (SmoMergeSoHeaderFragment smoMergeSoHeader : perfRecordSmoDataFragment.smoMergeSoHeaderList) {
        if (memcpy_s(ptr, mapOffset-(ptr - binaryData.data()), &(smoMergeSoHeader), sizeof(smoMergeSoHeader)) != 0) {
            HLOGE("memcpy_s return failed in PutSmoDataToRecord with smoMergeSoHeader");
            return;
        }
        ptr += sizeof(smoMergeSoHeader);
    }
    for (AdltMapFragment adltMap : perfRecordSmoDataFragment.adltMapList) {
        if (memcpy_s(ptr, mapOffset-(ptr - binaryData.data()), &(adltMap), sizeof(adltMap)) != 0) {
            HLOGE("memcpy_s return failed in PutSmoDataToRecord with adltMap");
            return;
        }
        ptr += sizeof(adltMap);
    }
    std::copy(perfRecordSmoDataFragment.strtab.begin(), perfRecordSmoDataFragment.strtab.end(), ptr);
    ptr += perfRecordSmoDataFragment.strtab.size();
    uint16_t fragmentLength_ = PerfRecordSmoDetachingEvent::fragmentLength_;
    uint16_t fragmentNum_ = (mapOffset + fragmentLength_ - 1) / fragmentLength_;
    for (uint16_t i = 0; i < fragmentNum_; i++) {
        std::vector<uint8_t> subData(i == (fragmentNum_ - 1) ? mapOffset - i * fragmentLength_
                                                             : fragmentLength_);
        std::copy(binaryData.begin() + i*fragmentLength_,
            ((i == (fragmentNum_ - 1)) ? binaryData.end() : (binaryData.begin() + (i + 1) * fragmentLength_)),
            subData.begin());
        std::shared_ptr<PerfRecordSmoDetachingEvent> perfRecordSmo =
            std::make_shared<PerfRecordSmoDetachingEvent>(subData, fragmentNum_, i);
        recordCallBack_(*perfRecordSmo);
    }
}

std::vector<uint8_t> SmoProcessor::UpdateBinaryDataFromRecord(PerfRecordSmoDetachingEvent& record)
{
    std::vector<uint8_t> binaryData;
    const size_t fragmentSize = record.binaryData.size();
    if (record.allFragmentNum_ == 0 || record.fragmentNum_ >= record.allFragmentNum_ ||
        fragmentSize == 0 || fragmentSize > PerfRecordSmoDetachingEvent::fragmentLength_ ||
        (record.fragmentNum_ + 1 < record.allFragmentNum_ &&
            fragmentSize != PerfRecordSmoDetachingEvent::fragmentLength_)) {
        HLOGW("invalid smo fragment metadata");
        return binaryData;
    }
    auto insertResult = binaryDataMap_.emplace(record.fragmentNum_, record.binaryData);
    if (!insertResult.second) {
        HLOGW("duplicate smo fragment %u", record.fragmentNum_);
        return binaryData;
    }
    if (binaryDataMap_.size() != record.allFragmentNum_) {
        return binaryData;
    }

    size_t totalSize = 0;
    uint32_t expectedFragment = 0;
    for (const auto& [fragmentNum, fragment] : binaryDataMap_) {
        if (fragmentNum != expectedFragment || fragment.empty()) {
            HLOGW("smo fragments are not continuous");
            binaryDataMap_.clear();
            return binaryData;
        }
        totalSize += fragment.size();
        expectedFragment++;
    }
    binaryData.reserve(totalSize);
    for (const auto& entry : binaryDataMap_) {
        binaryData.insert(binaryData.end(), entry.second.begin(), entry.second.end());
    }
    binaryDataMap_.clear();
    return binaryData;
}

void SmoProcessor::UpdateFromRecord(PerfRecordSmoDetachingEvent& record)
{
    std::vector<uint8_t> binaryData = UpdateBinaryDataFromRecord(record);
    if (binaryData.size() < RECORD_HEADER_SIZE) {
        return;
    }
    const uint8_t* data = binaryData.data();
    const size_t dataSize = binaryData.size();
    SmoHeaderFragment smoHeader {};
    if (memcpy_s(&smoHeader, sizeof(smoHeader), data, sizeof(smoHeader)) != EOK) {
        HLOGW("failed to read smo header");
        return;
    }
    std::map<std::string, std::vector<AdltMapDataFragment>> pendingSoMappingMap;
    std::map<std::string, std::unordered_set<std::string>> pendingOriginSoMap;
    for (uint32_t i = 0; i < smoHeader.soNumber; i++) {
        const uint64_t headerOffset = RECORD_HEADER_SIZE + static_cast<uint64_t>(i) * SMO_MERGE_SO_HEADER_SIZE;
        if (headerOffset + SMO_MERGE_SO_HEADER_SIZE > dataSize) {
            return;
        }
        SmoMergeSoHeaderFragment smoMergeSoHeader {};
        if (memcpy_s(&smoMergeSoHeader, sizeof(smoMergeSoHeader), data + headerOffset,
            sizeof(smoMergeSoHeader)) != EOK) {
            HLOGW("failed to read smo merged so header");
            return;
        }
        if (!ParseSmoSoFragment(data, dataSize, smoMergeSoHeader, pendingSoMappingMap, pendingOriginSoMap)) {
            return;
        }
    }
    for (auto& entry : pendingSoMappingMap) {
        soMappingMap_.emplace(entry.first, std::move(entry.second));
    }
    for (auto& entry : pendingOriginSoMap) {
        originSoMap_.emplace(entry.first, std::move(entry.second));
    }
    UpdateFilesFromSmoRecordData();

    symbolManager_.SetSoMappingMap(soMappingMap_);
}

bool SmoProcessor::ParseSmoSoFragment(const uint8_t* data, size_t dataSize,
    const SmoMergeSoHeaderFragment& smoMergeSoHeader,
    std::map<std::string, std::vector<AdltMapDataFragment>>& soMappingMap,
    std::map<std::string, std::unordered_set<std::string>>& originSoMap)
{
    if (data == nullptr || smoMergeSoHeader.mapOffset > dataSize ||
        smoMergeSoHeader.mapSize > dataSize - smoMergeSoHeader.mapOffset ||
        smoMergeSoHeader.mapSize % sizeof(AdltMapFragment) != 0 ||
        smoMergeSoHeader.strtabOffset > dataSize ||
        smoMergeSoHeader.strtabSize > dataSize - smoMergeSoHeader.strtabOffset ||
        smoMergeSoHeader.soOffset >= dataSize) {
        HLOGW("smo merged so header out of assembled bounds");
        return false;
    }
    std::vector<AdltMapDataFragment> adltMapDataList;
    std::unordered_set<std::string> soNames;
    const size_t mapNumber = smoMergeSoHeader.mapSize / sizeof(AdltMapFragment);
    for (size_t j = 0; j < mapNumber; j++) {
        AdltMapFragment adltMap {};
        const size_t mapEntryOffset = smoMergeSoHeader.mapOffset + j * sizeof(AdltMapFragment);
        if (memcpy_s(&adltMap, sizeof(adltMap), data + mapEntryOffset, sizeof(adltMap)) != EOK) {
            HLOGW("failed to read smo adlt map entry");
            return false;
        }
        std::string soName;
        if (!GetBoundedString(data + smoMergeSoHeader.strtabOffset, smoMergeSoHeader.strtabSize,
            adltMap.nameOffset, soName)) {
            HLOGW("smo original so name is outside the string table");
            return false;
        }
        adltMapDataList.push_back({adltMap.pcBegin, adltMap.pcEnd, adltMap.psodIndex, soName});
        soNames.insert(soName);
    }
    std::sort(adltMapDataList.begin(), adltMapDataList.end(),
        [](const AdltMapDataFragment& a, const AdltMapDataFragment& b) {
            return a.pcBegin < b.pcBegin;
        });
    std::string filePath;
    if (!GetBoundedString(data, dataSize, smoMergeSoHeader.soOffset, filePath)) {
        HLOGW("smo merged so path is invalid");
        return false;
    }
    soMappingMap.emplace(filePath, std::move(adltMapDataList));
    originSoMap.emplace(filePath, std::move(soNames));
    return true;
}

void SmoProcessor::UpdateFilesFromSmoRecordData()
{
    HLOGV("symbolsFiles_ origin size:%zu, mapsize:%zu", symbolsFiles_.size(), originSoMap_.size());
    for (const auto& mapEntry : originSoMap_) {
        const std::string& soName = mapEntry.first;
        const std::unordered_set<std::string>& originSoList = mapEntry.second;
        HLOGV("originSoList size:%zu", originSoList.size());
        for (const auto& data : originSoList) {
            std::string extendFilePath = soName + ":" + data;
            auto it = std::find_if(symbolsFiles_.begin(), symbolsFiles_.end(),
                [&extendFilePath](const std::unique_ptr<SymbolsFile>& file) {
                return file->filePath_ == extendFilePath;
            });
            if (it != symbolsFiles_.end()) {
                continue;
            }
            std::unique_ptr<SymbolsFile> symbolsFile = SymbolsFile::CreateSymbolsFile(extendFilePath);
            registerFunc_(std::move(symbolsFile));
            HLOGV("add new symbolsFile:%s", extendFilePath.c_str());
        }
    }
    HLOGV("symbolsFiles_ new size:%zu", symbolsFiles_.size());
}

void SmoProcessor::Clear()
{
    soMappingMap_.clear();
    originSoMap_.clear();
    binaryDataMap_.clear();
    savedSmoPathList_.clear();
}

} // namespace HiPerf
} // namespace Developtools
} // namespace OHOS
