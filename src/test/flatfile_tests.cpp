// Copyright (c) 2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <clientversion.h>
#include <flatfile.h>
#include <streams.h>
#include <test/setup_common.h>
#include <util/system.h>

#include <atomic>
#include <thread>
#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(flatfile_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(flatfile_filename)
{
    const auto data_dir = GetDataDir();

    FlatFilePos pos(456, 789);

    FlatFileSeq seq1(data_dir, "a", 16 * 1024);
    BOOST_CHECK_EQUAL(seq1.FileName(pos), data_dir / "a00456.dat");

    FlatFileSeq seq2(data_dir / "a", "b", 16 * 1024);
    BOOST_CHECK_EQUAL(seq2.FileName(pos), data_dir / "a" / "b00456.dat");
}

BOOST_AUTO_TEST_CASE(flatfile_open)
{
    const auto data_dir = GetDataDir();
    FlatFileSeq seq(data_dir, "a", 16 * 1024);

    std::string line1("A purely peer-to-peer version of electronic cash would allow online "
                      "payments to be sent directly from one party to another without going "
                      "through a financial institution.");
    std::string line2("Digital signatures provide part of the solution, but the main benefits are "
                      "lost if a trusted third party is still required to prevent double-spending.");

    size_t pos1 = 0;
    size_t pos2 = pos1 + GetSerializeSize(line1, CLIENT_VERSION);

    // Write first line to file.
    {
        CAutoFile file(seq.Open(FlatFilePos(0, pos1)), SER_DISK, CLIENT_VERSION);
        file << LIMITED_STRING(line1, 256);
    }

    // Attempt to append to file opened in read-only mode.
    {
        CAutoFile file(seq.Open(FlatFilePos(0, pos2), true), SER_DISK, CLIENT_VERSION);
        BOOST_CHECK_THROW(file << LIMITED_STRING(line2, 256), std::ios_base::failure);
    }

    // Append second line to file.
    {
        CAutoFile file(seq.Open(FlatFilePos(0, pos2)), SER_DISK, CLIENT_VERSION);
        file << LIMITED_STRING(line2, 256);
    }

    // Read text from file in read-only mode.
    {
        std::string text;
        CAutoFile file(seq.Open(FlatFilePos(0, pos1), true), SER_DISK, CLIENT_VERSION);

        file >> LIMITED_STRING(text, 256);
        BOOST_CHECK_EQUAL(text, line1);

        file >> LIMITED_STRING(text, 256);
        BOOST_CHECK_EQUAL(text, line2);
    }

    // Read text from file with position offset.
    {
        std::string text;
        CAutoFile file(seq.Open(FlatFilePos(0, pos2)), SER_DISK, CLIENT_VERSION);

        file >> LIMITED_STRING(text, 256);
        BOOST_CHECK_EQUAL(text, line2);
    }

    // Ensure another file in the sequence has no data.
    {
        std::string text;
        CAutoFile file(seq.Open(FlatFilePos(1, pos2)), SER_DISK, CLIENT_VERSION);
        BOOST_CHECK_THROW(file >> LIMITED_STRING(text, 256), std::ios_base::failure);
    }
}

BOOST_AUTO_TEST_CASE(flatfile_allocate)
{
    const auto data_dir = GetDataDir();
    FlatFileSeq seq(data_dir, "a", 100);

    bool out_of_space;

    BOOST_CHECK_EQUAL(seq.Allocate(FlatFilePos(0, 0), 1, out_of_space), 100);
    BOOST_CHECK_EQUAL(fs::file_size(seq.FileName(FlatFilePos(0, 0))), 100);
    BOOST_CHECK(!out_of_space);

    BOOST_CHECK_EQUAL(seq.Allocate(FlatFilePos(0, 99), 1, out_of_space), 0);
    BOOST_CHECK_EQUAL(fs::file_size(seq.FileName(FlatFilePos(0, 99))), 100);
    BOOST_CHECK(!out_of_space);

    BOOST_CHECK_EQUAL(seq.Allocate(FlatFilePos(0, 99), 2, out_of_space), 101);
    BOOST_CHECK_EQUAL(fs::file_size(seq.FileName(FlatFilePos(0, 99))), 200);
    BOOST_CHECK(!out_of_space);
}

BOOST_AUTO_TEST_CASE(flatfile_flush)
{
    const auto data_dir = GetDataDir();
    FlatFileSeq seq(data_dir, "a", 100);

    bool out_of_space;
    seq.Allocate(FlatFilePos(0, 0), 1, out_of_space);

    // Flush without finalize should not truncate file.
    seq.Flush(FlatFilePos(0, 1));
    BOOST_CHECK_EQUAL(fs::file_size(seq.FileName(FlatFilePos(0, 1))), 100);

    // Flush with finalize should truncate file.
    seq.Flush(FlatFilePos(0, 1), true);
    BOOST_CHECK_EQUAL(fs::file_size(seq.FileName(FlatFilePos(0, 1))), 1);
}

// emercoin: shared read-only handles
static FlatFileSeq SharedSeq() { return FlatFileSeq(GetDataDir(), "s", 16 * 1024); }

// File n holds numbers n * 10000 + i; 3000 numbers do not fit into the reader's buffer
static void WriteSharedFiles(int files)
{
    for (int n = 0; n < files; n++) {
        CAutoFile file(SharedSeq().Open(FlatFilePos(n, 0)), SER_DISK, CLIENT_VERSION);
        for (uint32_t i = 0; i < 3000; i++) file << (uint32_t)(n * 10000 + i);
    }
}

BOOST_AUTO_TEST_CASE(flatfile_shared_reader)
{
    FlatFileCache cache(SharedSeq);

    BOOST_CHECK(cache.Open(FlatFilePos()).IsNull());
    BOOST_CHECK(cache.Open(FlatFilePos(0, 0)).IsNull()); // no such file
    {
        FlatFileReader reader(FlatFileHandle(), 0, SER_DISK, CLIENT_VERSION);
        uint32_t v;
        BOOST_CHECK(reader.IsNull());
        BOOST_CHECK_THROW(reader >> v, std::ios_base::failure);
    }

    const int files = 40; // more than the cache keeps open
    WriteSharedFiles(files);
    for (int pass = 0; pass < 2; pass++) {
        for (int n = 0; n < files; n++) {
            FlatFileReader reader(cache.Open(FlatFilePos(n, 0)), 8, SER_DISK, CLIENT_VERSION);
            uint32_t v;
            for (uint32_t i = 2; i < 3000; i++) {
                reader >> v;
                BOOST_REQUIRE_EQUAL(v, n * 10000 + i);
            }
            BOOST_CHECK_THROW(reader >> v, std::ios_base::failure); // end of file
        }
    }

    uint32_t v1, v2, v3;
    {
        // Two readers of one file do not disturb each other; file 17 needs the slot they use
        FlatFileReader r1(cache.Open(FlatFilePos(1, 0)), 0, SER_DISK, CLIENT_VERSION);
        FlatFileReader r2(cache.Open(FlatFilePos(1, 0)), 0, SER_DISK, CLIENT_VERSION);
        FlatFileReader r3(cache.Open(FlatFilePos(17, 0)), 0, SER_DISK, CLIENT_VERSION);
        cache.CloseUnused(); // these files are in use
        r1.ignore(2000 * 4);
        r1 >> v1; r2 >> v2; r3 >> v3;
        BOOST_CHECK_EQUAL(v1, 12000U);
        BOOST_CHECK_EQUAL(v2, 10000U);
        BOOST_CHECK_EQUAL(v3, 170000U);
        r1 >> v1; r2 >> v2; r3 >> v3;
        BOOST_CHECK_EQUAL(v1, 12001U);
        BOOST_CHECK_EQUAL(v2, 10001U);
        BOOST_CHECK_EQUAL(v3, 170001U);
    }

    // Data overwritten and appended after the file was opened is visible
    {
        CAutoFile file(SharedSeq().Open(FlatFilePos(1, 2999 * 4)), SER_DISK, CLIENT_VERSION);
        file << (uint32_t)77 << (uint32_t)88;
    }
    FlatFileReader r4(cache.Open(FlatFilePos(1, 0)), 2999 * 4, SER_DISK, CLIENT_VERSION);
    r4 >> v1 >> v2;
    BOOST_CHECK_EQUAL(v1, 77U);
    BOOST_CHECK_EQUAL(v2, 88U);
}

BOOST_AUTO_TEST_CASE(flatfile_shared_threads)
{
    // Threads fight for two slots, so files are evicted all the time
    const int files = 40;
    WriteSharedFiles(files);
    FlatFileCache cache(SharedSeq);
    std::atomic<int> errors{0};
    std::vector<std::thread> threads;
    for (uint32_t t = 0; t < 8; t++) {
        threads.emplace_back([&cache, &errors, t] {
            uint32_t rnd = t + 1;
            for (int k = 0; k < 20000; k++) {
                rnd = rnd * 1664525 + 1013904223;
                const uint32_t n = (rnd >> 28) % 3 * 16 + (rnd >> 27 & 1), i = (rnd >> 8) % 3000;
                uint32_t v = 0;
                try {
                    FlatFileReader reader(cache.Open(FlatFilePos(n, 0)), i * 4, SER_DISK, CLIENT_VERSION);
                    reader >> v;
                } catch (const std::exception&) {
                }
                if (v != n * 10000 + i) errors++;
            }
        });
    }
    for (auto& thread : threads) thread.join();
    BOOST_CHECK_EQUAL(errors, 0);
}

BOOST_AUTO_TEST_SUITE_END()
