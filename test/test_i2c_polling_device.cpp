// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES.

#include "queued-boot-progress/I2CPollingDevice.hpp"

#include <fcntl.h>
#include <linux/i2c-dev.h>
#include <linux/i2c.h>
#include <sys/types.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include <gmock/gmock.h>
#include <gtest/gtest.h>

namespace
{

using ::testing::InSequence;
using ::testing::Return;
using ::testing::StrEq;
using ::testing::StrictMock;

constexpr uint8_t bus = 16;
constexpr char busPath[] = "/dev/i2c-16";
constexpr uint8_t address = 0x50;
constexpr uint8_t setWriteAddress = 0xf0;
constexpr uint8_t setReadAddress = 0xf1;
constexpr uint8_t blockWrite = 0xf2;
constexpr uint8_t blockRead = 0xf3;
constexpr uint32_t registerAddress = 0x12345678;
constexpr uint32_t registerValue = 0x11223344;
constexpr auto fullResponse =
    std::to_array<uint8_t>({4, 0x44, 0x33, 0x22, 0x11});
constexpr std::size_t fullResponseLength = fullResponse.size();
constexpr int startupFd = 10000;
constexpr int operationFd = startupFd + 1;
constexpr int reopenedFd = operationFd + 1;

class MockI2CSyscalls
{
  public:
    MOCK_METHOD(int, openBus, (const char* path, int flags));
    MOCK_METHOD(int, setAddress, (int fd, int address));
    MOCK_METHOD(int, transfer, (int fd, i2c_rdwr_ioctl_data* messages));
    MOCK_METHOD(int, closeBus, (int fd));
};

// The test executable wraps the syscalls used by I2CPollingDevice.cpp.
MockI2CSyscalls* syscalls = nullptr;

using OpenFunction = int (*)(const char*, int, ...);

static int openBusOrFile(OpenFunction realOpen, const char* path, int flags,
                         va_list args)
{
    if (syscalls && path && std::string_view(path) == busPath)
    {
        return syscalls->openBus(path, flags);
    }

    // Library calls, including gcov's writes at exit, use the real open.
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE)
    {
        return realOpen(path, flags, va_arg(args, mode_t));
    }
    return realOpen(path, flags);
}

class I2CPollingDeviceTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        syscalls = &mock;
    }

    void TearDown() override
    {
        syscalls = nullptr;
    }

    void expectOpen(int fd)
    {
        EXPECT_CALL(mock, openBus(StrEq(busPath), O_RDWR | O_CLOEXEC))
            .WillOnce(Return(fd));
        EXPECT_CALL(mock, setAddress(fd, address)).WillOnce(Return(0));
    }

    void expectFrame(int fd, uint8_t command, std::size_t responseLength = 0,
                     int ioctlResult = 0)
    {
        EXPECT_CALL(mock, transfer(fd, ::testing::NotNull()))
            .WillOnce([=](int, i2c_rdwr_ioctl_data* transfer) {
                const bool hasRead = command == blockRead;
                EXPECT_EQ(transfer->nmsgs, hasRead ? 2u : 1u);
                const auto& write = transfer->msgs[0];
                EXPECT_EQ(write.addr, address);
                EXPECT_EQ(write.flags, 0);
                EXPECT_GE(write.len, 1);
                if (write.len > 0)
                {
                    EXPECT_EQ(write.buf[0], command);
                }
                if (hasRead && transfer->nmsgs == 2 && ioctlResult == 0)
                {
                    auto& read = transfer->msgs[1];
                    EXPECT_EQ(read.addr, address);
                    EXPECT_EQ(read.flags, I2C_M_RD);
                    EXPECT_EQ(read.len, fullResponseLength);
                    const std::size_t length =
                        std::min<std::size_t>(read.len, responseLength);
                    std::copy_n(fullResponse.begin(), length, read.buf);
                    read.len = static_cast<decltype(read.len)>(length);
                }
                if (ioctlResult < 0)
                {
                    errno = EIO;
                    return ioctlResult;
                }
                return static_cast<int>(transfer->nmsgs);
            });
    }

    void expectClose(int fd)
    {
        EXPECT_CALL(mock, closeBus(fd)).WillOnce(Return(0));
    }

    void expectStartup()
    {
        expectOpen(startupFd);
        expectFrame(startupFd, blockRead, fullResponseLength);
        expectClose(startupFd);
    }

    StrictMock<MockI2CSyscalls> mock;
};

TEST_F(I2CPollingDeviceTest, StartupClosesDescriptorAndDeviceCanBePolled)
{
    InSequence sequence;
    expectStartup();

    I2CPollingDevice device(bus, address);
    EXPECT_TRUE(device.isOpen());
    EXPECT_TRUE(::testing::Mock::VerifyAndClearExpectations(&mock));
}

TEST_F(I2CPollingDeviceTest, ReadsCloseAndReopenBetweenRegisterOperations)
{
    InSequence sequence;
    expectStartup();
    for (const int fd : {operationFd, reopenedFd})
    {
        expectOpen(fd);
        expectFrame(fd, setReadAddress);
        expectFrame(fd, blockRead, fullResponseLength);
        expectClose(fd);
    }

    I2CPollingDevice device(bus, address);
    for (int read = 0; read < 2; ++read)
    {
        uint32_t value = 0;
        EXPECT_TRUE(device.isOpen());
        EXPECT_TRUE(device.readRegisterValue(registerAddress, value));
        EXPECT_EQ(value, registerValue);
    }
}

TEST_F(I2CPollingDeviceTest, ShortReadClosesDescriptor)
{
    InSequence sequence;
    expectStartup();
    expectOpen(operationFd);
    expectFrame(operationFd, setReadAddress);
    expectFrame(operationFd, blockRead, 3);
    expectClose(operationFd);

    I2CPollingDevice device(bus, address);
    uint32_t value = 0;
    EXPECT_FALSE(device.readRegisterValue(registerAddress, value));
    EXPECT_EQ(value, 0u);
}

TEST_F(I2CPollingDeviceTest, FailedAddressFrameDrainsAndRetriesOnNewDescriptor)
{
    InSequence sequence;
    expectStartup();
    expectOpen(operationFd);
    expectFrame(operationFd, setReadAddress, 0, -1);
    expectClose(operationFd);
    expectOpen(reopenedFd);
    expectFrame(reopenedFd, blockRead, fullResponseLength);
    expectFrame(reopenedFd, setReadAddress);
    expectFrame(reopenedFd, blockRead, fullResponseLength);
    expectClose(reopenedFd);

    I2CPollingDevice device(bus, address);
    uint32_t value = 0;
    EXPECT_TRUE(device.readRegisterValue(registerAddress, value));
    EXPECT_EQ(value, registerValue);
}

TEST_F(I2CPollingDeviceTest, L1ResetClosesAfterAllFrames)
{
    InSequence sequence;
    expectStartup();
    expectOpen(operationFd);
    expectFrame(operationFd, blockWrite);
    expectFrame(operationFd, setWriteAddress);
    expectFrame(operationFd, blockWrite);
    expectClose(operationFd);

    I2CPollingDevice device(bus, address);
    EXPECT_TRUE(device.doL1Reset());
}

TEST_F(I2CPollingDeviceTest, FailedL1ResetClosesDescriptor)
{
    InSequence sequence;
    expectStartup();
    expectOpen(operationFd);
    expectFrame(operationFd, blockWrite);
    expectFrame(operationFd, setWriteAddress, 0, -1);
    expectClose(operationFd);

    I2CPollingDevice device(bus, address);
    EXPECT_FALSE(device.doL1Reset());
}

} // namespace

extern "C" int __real_open(const char* path, int flags, ...);
extern "C" int __real_open64(const char* path, int flags, ...);

extern "C" int __wrap_open(const char* path, int flags, ...)
{
    va_list args;
    va_start(args, flags);
    const int fd = openBusOrFile(__real_open, path, flags, args);
    va_end(args);
    return fd;
}

// Meson enables large-file support, which can redirect open() to open64().
extern "C" int __wrap_open64(const char* path, int flags, ...)
{
    va_list args;
    va_start(args, flags);
    const int fd = openBusOrFile(__real_open64, path, flags, args);
    va_end(args);
    return fd;
}

extern "C" int __wrap_ioctl(int fd, unsigned long request, ...)
{
    va_list args;
    va_start(args, request);
    int result = -1;
    switch (request)
    {
        case I2C_SLAVE:
            result = syscalls->setAddress(fd, va_arg(args, int));
            break;
        case I2C_RDWR:
            result = syscalls->transfer(fd, va_arg(args, i2c_rdwr_ioctl_data*));
            break;
        default:
            ADD_FAILURE() << "Unexpected ioctl request " << request;
            break;
    }
    va_end(args);
    return result;
}

extern "C" int __real_close(int fd);

extern "C" int __wrap_close(int fd)
{
    // GoogleTest may close its own real descriptors.
    if (syscalls && fd >= startupFd && fd <= reopenedFd)
    {
        return syscalls->closeBus(fd);
    }
    return __real_close(fd);
}
