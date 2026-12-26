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
#include <cstddef>
#include <cstring>
#include <functional>
#include <memory>
#include <securec.h>
#include <string>
#include <vector>

#include <gtest/gtest.h>

#include "perf_event_record.h"
#include "runtime_context.h"
#include "smo_processor.h"
#include "symbol_manager.h"
#include "symbols_file.h"

using namespace testing::ext;
using namespace OHOS::Developtools::HiPerf;

namespace {
constexpr size_t FRAGMENT_LENGTH = PerfRecordSmoDetachingEvent::fragmentLength_;
constexpr uint16_t TWO_FRAGMENTS = 2;
constexpr uint32_t EXACT_MULTIPLE_MAP_OFFSET = TWO_FRAGMENTS * FRAGMENT_LENGTH;
constexpr uint32_t OVERSIZED_MAP_SIZE = 0x10000;
constexpr uint8_t TRUNCATED_PAYLOAD_BYTE = 0xab;
constexpr uint32_t OUT_OF_BOUND_SO_OFFSET = sizeof(SmoHeaderFragment) +
    sizeof(SmoMergeSoHeaderFragment) + 1;

// wire layout offsets derived from the record structs
constexpr size_t OFFSET_SO_NUMBER = offsetof(SmoHeaderFragment, soNumber);
constexpr size_t OFFSET_MERGE_SO_HEADERS = sizeof(SmoHeaderFragment);
constexpr size_t OFFSET_MAP_AREA = OFFSET_MERGE_SO_HEADERS + sizeof(SmoMergeSoHeaderFragment);
constexpr size_t OFFSET_STRTAB = OFFSET_MAP_AREA + sizeof(AdltMapFragment);
constexpr size_t OFFSET_SO_NAME = OFFSET_STRTAB + sizeof("somename");
constexpr size_t PAYLOAD_SIZE = OFFSET_SO_NAME + sizeof("libok.so");
constexpr size_t FIELD_MAP_OFFSET = offsetof(SmoMergeSoHeaderFragment, mapOffset);
constexpr size_t FIELD_MAP_SIZE = offsetof(SmoMergeSoHeaderFragment, mapSize);
constexpr size_t FIELD_STRTAB_OFFSET = offsetof(SmoMergeSoHeaderFragment, strtabOffset);
constexpr size_t FIELD_STRTAB_SIZE = offsetof(SmoMergeSoHeaderFragment, strtabSize);
constexpr size_t FIELD_SO_OFFSET = offsetof(SmoMergeSoHeaderFragment, soOffset);
constexpr size_t FIELD_NAME_OFFSET = offsetof(AdltMapFragment, nameOffset);
constexpr uint32_t ONE_SO_IN_HEADER = 1;
constexpr uint32_t TWO_SO_IN_HEADER = 2;

void PutU32(std::vector<uint8_t>& data, size_t offset, uint32_t value)
{
    ASSERT_LE(offset + sizeof(value), data.size());
    if (memcpy_s(data.data() + offset, data.size() - offset, &value, sizeof(value)) != EOK) {
        ADD_FAILURE() << "PutU32 memcpy_s failed";
    }
}

void PutString(std::vector<uint8_t>& data, size_t offset, const char* str, size_t strSize)
{
    ASSERT_LE(offset + strSize, data.size());
    if (memcpy_s(data.data() + offset, data.size() - offset, str, strSize) != EOK) {
        ADD_FAILURE() << "PutString memcpy_s failed";
    }
}

// well formed layout: smoHeader + one merged so header + one adlt map + strtab + soName
std::vector<uint8_t> MakeWellFormedPayload(const std::string& soName)
{
    std::vector<uint8_t> payload(PAYLOAD_SIZE, 0);
    PutU32(payload, OFFSET_SO_NUMBER, ONE_SO_IN_HEADER);
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_MAP_OFFSET, OFFSET_MAP_AREA);
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_MAP_SIZE, sizeof(AdltMapFragment));
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_STRTAB_OFFSET, OFFSET_STRTAB);
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_STRTAB_SIZE, sizeof("somename"));
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_SO_OFFSET, OFFSET_SO_NAME);
    PutU32(payload, OFFSET_MAP_AREA + FIELD_NAME_OFFSET, 0);
    PutString(payload, OFFSET_STRTAB, "somename", sizeof("somename"));
    PutString(payload, OFFSET_SO_NAME, soName.c_str(), soName.size() + 1);
    return payload;
}

// merged so header only: smoHeader + one merged so header
std::vector<uint8_t> MakeHeaderOnlyPayload(uint32_t mapOffset, uint32_t mapSize,
                                           uint32_t strtabOffset, uint32_t strtabSize,
                                           uint32_t soOffset)
{
    std::vector<uint8_t> payload(OFFSET_MAP_AREA, 0);
    PutU32(payload, OFFSET_SO_NUMBER, ONE_SO_IN_HEADER);
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_MAP_OFFSET, mapOffset);
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_MAP_SIZE, mapSize);
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_STRTAB_OFFSET, strtabOffset);
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_STRTAB_SIZE, strtabSize);
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_SO_OFFSET, soOffset);
    return payload;
}

std::vector<uint8_t> MakeUnalignedPayload()
{
    constexpr size_t mapOffset = OFFSET_MAP_AREA + 1;
    constexpr size_t strtabOffset = mapOffset + sizeof(AdltMapFragment);
    constexpr size_t soOffset = strtabOffset + sizeof("somename");
    std::vector<uint8_t> payload(soOffset + sizeof("libok.so"), 0);
    PutU32(payload, OFFSET_SO_NUMBER, ONE_SO_IN_HEADER);
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_MAP_OFFSET, mapOffset);
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_MAP_SIZE, sizeof(AdltMapFragment));
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_STRTAB_OFFSET, strtabOffset);
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_STRTAB_SIZE, sizeof("somename"));
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_SO_OFFSET, soOffset);
    PutU32(payload, mapOffset + FIELD_NAME_OFFSET, 0);
    PutString(payload, strtabOffset, "somename", sizeof("somename"));
    PutString(payload, soOffset, "libok.so", sizeof("libok.so"));
    return payload;
}

std::vector<uint8_t> MakeTwoSoPayloadWithInvalidSecond()
{
    constexpr size_t secondHeader = OFFSET_MERGE_SO_HEADERS + sizeof(SmoMergeSoHeaderFragment);
    constexpr size_t firstPath = secondHeader + sizeof(SmoMergeSoHeaderFragment);
    std::vector<uint8_t> payload(firstPath + sizeof("libA.so"), 0);
    PutU32(payload, OFFSET_SO_NUMBER, TWO_SO_IN_HEADER);
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_MAP_OFFSET, firstPath);
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_MAP_SIZE, 0);
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_SO_OFFSET, firstPath);
    PutU32(payload, secondHeader + FIELD_MAP_OFFSET, firstPath);
    PutU32(payload, secondHeader + FIELD_MAP_SIZE, OVERSIZED_MAP_SIZE);
    PutU32(payload, secondHeader + FIELD_SO_OFFSET, firstPath);
    PutString(payload, firstPath, "libA.so", sizeof("libA.so"));
    return payload;
}
} // namespace

class SmoProcessorTest : public testing::Test {
protected:
    void SetUp() override
    {
        processor_ = std::make_unique<SmoProcessor>(files_, manager_, noRegister_);
    }
    void TearDown() override
    {
        processor_->Clear();
    }
    static int32_t NoRegister(std::unique_ptr<SymbolsFile> file)
    {
        return 0;
    }
    std::vector<std::unique_ptr<SymbolsFile>> files_;
    RuntimeContext ctx_;
    std::vector<OHOS::HiviewDFX::DfxMap> kernelMaps_;
    SymbolManager manager_ {files_, kernelMaps_, ctx_};
    std::unique_ptr<SmoProcessor> processor_ {nullptr};
    static const SmoProcessor::SymbolsFileRegisterFunc noRegister_;
};

const SmoProcessor::SymbolsFileRegisterFunc SmoProcessorTest::noRegister_ =
    SmoProcessorTest::NoRegister;

HWTEST_F(SmoProcessorTest, UpdateFromRecordWellFormed, TestSize.Level1)
{
    PerfRecordSmoDetachingEvent record(MakeWellFormedPayload("libok.so"), 1, 0);
    processor_->UpdateFromRecord(record);
    const auto& soMapping = processor_->GetSoMappingMap();
    ASSERT_EQ(soMapping.size(), 1u);
    auto it = soMapping.find("libok.so");
    ASSERT_NE(it, soMapping.end());
    ASSERT_EQ(it->second.size(), 1u);
    EXPECT_EQ(it->second[0].originalSoName, "somename");
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordTruncatedHeader, TestSize.Level2)
{
    std::vector<uint8_t> payload = {TRUNCATED_PAYLOAD_BYTE};
    PerfRecordSmoDetachingEvent record(payload, 1, 0);
    processor_->UpdateFromRecord(record);
    EXPECT_EQ(processor_->GetSoMappingMap().size(), 0u);
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordSoOffsetOutOfBounds, TestSize.Level2)
{
    // soOffset one byte past the payload still passes the declared fragment bound
    PerfRecordSmoDetachingEvent record(
        MakeHeaderOnlyPayload(OFFSET_MERGE_SO_HEADERS, 0, 0, 0, OUT_OF_BOUND_SO_OFFSET), 1, 0);
    processor_->UpdateFromRecord(record);
    EXPECT_EQ(processor_->GetSoMappingMap().size(), 0u);
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordMapSizeOutOfBounds, TestSize.Level2)
{
    // oversized mapSize walks the adlt map array far past the payload
    PerfRecordSmoDetachingEvent record(
        MakeHeaderOnlyPayload(OFFSET_MERGE_SO_HEADERS, OVERSIZED_MAP_SIZE, 0, 0, 0), 1, 0);
    processor_->UpdateFromRecord(record);
    EXPECT_EQ(processor_->GetSoMappingMap().size(), 0u);
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordNewStreamReplacesFragments, TestSize.Level2)
{
    PerfRecordSmoDetachingEvent first(MakeWellFormedPayload("libA.so"), 1, 0);
    processor_->UpdateFromRecord(first);
    EXPECT_EQ(processor_->GetSoMappingMap().count("libA.so"), 1u);

    // same size second stream: before the fix its fragments were dropped silently
    PerfRecordSmoDetachingEvent second(MakeWellFormedPayload("libB.so"), 1, 0);
    processor_->UpdateFromRecord(second);
    EXPECT_EQ(processor_->GetSoMappingMap().count("libA.so"), 1u);
    EXPECT_EQ(processor_->GetSoMappingMap().count("libB.so"), 1u);
}

HWTEST_F(SmoProcessorTest, PutSmoDataToRecordExactMultiple, TestSize.Level2)
{
    std::vector<size_t> fragmentSizes;
    auto callback = [&fragmentSizes](PerfEventRecord& record) -> bool {
        auto& smo = static_cast<PerfRecordSmoDetachingEvent&>(record);
        fragmentSizes.push_back(smo.binaryData.size());
        return true;
    };
    processor_->SetRecordMode(callback);
    PerfRecordSmoDataFragment fragment;
    processor_->PutSmoDataToRecord(fragment, EXACT_MULTIPLE_MAP_OFFSET);
    ASSERT_EQ(fragmentSizes.size(), 2u);
    EXPECT_EQ(fragmentSizes[0], FRAGMENT_LENGTH);
    EXPECT_EQ(fragmentSizes[1], FRAGMENT_LENGTH);
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordOutOfOrderFragments, TestSize.Level1)
{
    auto payload = MakeWellFormedPayload("libok.so");
    payload.resize(FRAGMENT_LENGTH + payload.size(), 0);
    std::vector<uint8_t> part0(payload.begin(), payload.begin() + FRAGMENT_LENGTH);
    std::vector<uint8_t> part1(payload.begin() + FRAGMENT_LENGTH, payload.end());
    PerfRecordSmoDetachingEvent second(part1, TWO_FRAGMENTS, 1);
    processor_->UpdateFromRecord(second);
    EXPECT_TRUE(processor_->GetSoMappingMap().empty());
    PerfRecordSmoDetachingEvent first(part0, TWO_FRAGMENTS, 0);
    processor_->UpdateFromRecord(first);
    EXPECT_EQ(processor_->GetSoMappingMap().count("libok.so"), 1u);
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordRejectsInvalidFragmentMetadata, TestSize.Level2)
{
    PerfRecordSmoDetachingEvent invalidIndex(MakeWellFormedPayload("libok.so"), 1, 1);
    processor_->UpdateFromRecord(invalidIndex);
    EXPECT_TRUE(processor_->GetSoMappingMap().empty());
    PerfRecordSmoDetachingEvent emptyPayload(std::vector<uint8_t>(), 1, 0);
    processor_->UpdateFromRecord(emptyPayload);
    EXPECT_TRUE(processor_->GetSoMappingMap().empty());
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordSoOffsetAtEndRejected, TestSize.Level2)
{
    PerfRecordSmoDetachingEvent record(
        MakeHeaderOnlyPayload(OFFSET_MERGE_SO_HEADERS, 0, 0, 0, OFFSET_MAP_AREA), 1, 0);
    processor_->UpdateFromRecord(record);
    EXPECT_TRUE(processor_->GetSoMappingMap().empty());
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordNameOffsetOutOfBoundsRejected, TestSize.Level2)
{
    auto payload = MakeWellFormedPayload("libok.so");
    PutU32(payload, OFFSET_MAP_AREA + FIELD_NAME_OFFSET, UINT32_MAX);
    PerfRecordSmoDetachingEvent record(payload, 1, 0);
    processor_->UpdateFromRecord(record);
    EXPECT_TRUE(processor_->GetSoMappingMap().empty());
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordMissingStringTerminatorRejected, TestSize.Level2)
{
    auto payload = MakeWellFormedPayload("libok.so");
    payload[OFFSET_STRTAB + sizeof("somename") - 1] = 'X';
    PerfRecordSmoDetachingEvent record(payload, 1, 0);
    processor_->UpdateFromRecord(record);
    EXPECT_TRUE(processor_->GetSoMappingMap().empty());
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordMapSizeNotMultipleRejected, TestSize.Level2)
{
    auto payload = MakeWellFormedPayload("libok.so");
    PutU32(payload, OFFSET_MERGE_SO_HEADERS + FIELD_MAP_SIZE, sizeof(AdltMapFragment) - 1);
    PerfRecordSmoDetachingEvent record(payload, 1, 0);
    processor_->UpdateFromRecord(record);
    EXPECT_TRUE(processor_->GetSoMappingMap().empty());
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordUnalignedMap, TestSize.Level1)
{
    PerfRecordSmoDetachingEvent record(MakeUnalignedPayload(), 1, 0);
    processor_->UpdateFromRecord(record);
    const auto& soMapping = processor_->GetSoMappingMap();
    ASSERT_EQ(soMapping.count("libok.so"), 1u);
    ASSERT_EQ(soMapping.at("libok.so").size(), 1u);
    EXPECT_EQ(soMapping.at("libok.so")[0].originalSoName, "somename");
}

HWTEST_F(SmoProcessorTest, UpdateFromRecordFailureIsAtomic, TestSize.Level1)
{
    PerfRecordSmoDetachingEvent invalid(MakeTwoSoPayloadWithInvalidSecond(), 1, 0);
    processor_->UpdateFromRecord(invalid);
    EXPECT_TRUE(processor_->GetSoMappingMap().empty());

    PerfRecordSmoDetachingEvent valid(MakeWellFormedPayload("libB.so"), 1, 0);
    processor_->UpdateFromRecord(valid);
    EXPECT_EQ(processor_->GetSoMappingMap().count("libA.so"), 0u);
    EXPECT_EQ(processor_->GetSoMappingMap().count("libB.so"), 1u);
}

HWTEST_F(SmoProcessorTest, AppendNullTerminated, TestSize.Level1)
{
    std::string output;
    SmoProcessor::AppendNullTerminated(output, "A.so");
    SmoProcessor::AppendNullTerminated(output, "B.so");
    const std::string expected("A.so\0B.so\0", 10);
    EXPECT_EQ(output, expected);
}
