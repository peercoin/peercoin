// Copyright (c) 2026 The Emercoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Coin-days of the minting view: the same GetCoinDayWeight() as in consensus.

#include <amount.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <kernelrecord.h>
#include <test/setup_common.h>
#include <util/time.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(kernelrecord_tests, BasicTestingSetup)

static const int64_t DAY = 24 * 60 * 60;

static uint64_t CoinAge(CAmount value, int64_t age)
{
    const int64_t now = 1700000000;
    SetMockTime(now);
    uint64_t coin_age = KernelRecord(uint256(), now - age, "", value, 0, false).getCoinAge();
    SetMockTime(0);
    return coin_age;
}

BOOST_AUTO_TEST_CASE(coin_age)
{
    // Mainnet: min age is 30 days, full weight is at 90
    BOOST_CHECK_EQUAL(CoinAge(1000 * COIN, 0), 0U);
    BOOST_CHECK_EQUAL(CoinAge(1000 * COIN, 30 * DAY - 1), 0U);
    BOOST_CHECK_EQUAL(CoinAge(1000 * COIN, 30 * DAY), 0U);
    // It grows within the first day after the min age
    BOOST_CHECK_EQUAL(CoinAge(1000 * COIN, 30 * DAY + DAY / 10), 100U);
    BOOST_CHECK_EQUAL(CoinAge(1000 * COIN, 31 * DAY), 1000U);
    BOOST_CHECK_EQUAL(CoinAge(1000 * COIN, 90 * DAY), 60000U);
    BOOST_CHECK_EQUAL(CoinAge(1000 * COIN, 900 * DAY), 60000U);
    // Too small to mint at any age
    BOOST_CHECK_EQUAL(CoinAge(COIN / 100, 90 * DAY), 0U);
    // value * seconds doesn't fit into 64 bits
    BOOST_CHECK_EQUAL(CoinAge(100000000 * COIN, 90 * DAY), 6000000000U);
}

BOOST_AUTO_TEST_CASE(coin_age_testnet)
{
    // Testnet: min age is 1 day
    SelectParams(CBaseChainParams::TESTNET);
    BOOST_CHECK_EQUAL(CoinAge(1000 * COIN, DAY - 1), 0U);
    BOOST_CHECK_EQUAL(CoinAge(1000 * COIN, DAY + DAY / 10), 100U);
    BOOST_CHECK_EQUAL(CoinAge(1000 * COIN, 2 * DAY), 1000U);
    BOOST_CHECK_EQUAL(CoinAge(1000 * COIN, 90 * DAY), 89000U);
    BOOST_CHECK_EQUAL(CoinAge(1000 * COIN, 900 * DAY), 89000U);
    SelectParams(CBaseChainParams::MAIN);
}

BOOST_AUTO_TEST_SUITE_END()
