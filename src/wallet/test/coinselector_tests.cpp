// Copyright (c) 2017-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/wallet.h>
#include <wallet/coinselection.h>
#include <wallet/coincontrol.h>
#include <amount.h>
#include <primitives/transaction.h>
#include <random.h>
#include <test/setup_common.h>
#include <wallet/test/wallet_test_fixture.h>

#include <boost/test/unit_test.hpp>
#include <random>

BOOST_FIXTURE_TEST_SUITE(coinselector_tests, WalletTestingSetup)

// how many times to run all the tests to have a chance to catch errors that only show up with particular random shuffles
#define RUN_TESTS 100

// some tests fail 1% of the time due to bad luck.
// we repeat those tests this many times and only complain if all iterations of the test fail
#define RANDOM_REPEATS 5

std::vector<std::unique_ptr<CWalletTx>> wtxn;

typedef std::set<CInputCoin> CoinSet;

static std::vector<COutput> vCoins;
static auto testChain = interfaces::MakeChain();
static CWallet testWallet(testChain.get(), WalletLocation(), WalletDatabase::CreateDummy());
static CAmount balance = 0;

CoinEligibilityFilter filter_standard(1, 6, 0);
CoinEligibilityFilter filter_confirmed(1, 1, 0);
CoinEligibilityFilter filter_standard_extra(6, 6, 0);
CoinSelectionParams coin_selection_params(false, 0, 0, CFeeRate(0), 0);

static void add_coin(const CAmount& nValue, int nInput, std::vector<CInputCoin>& set)
{
    CMutableTransaction tx;
    tx.vout.resize(nInput + 1);
    tx.vout[nInput].nValue = nValue;
    set.emplace_back(MakeTransactionRef(tx), nInput);
}

static void add_coin(const CAmount& nValue, int nInput, CoinSet& set)
{
    CMutableTransaction tx;
    tx.vout.resize(nInput + 1);
    tx.vout[nInput].nValue = nValue;
    set.emplace(MakeTransactionRef(tx), nInput);
}

static void add_coin(const CAmount& nValue, int nAge = 6*24, bool fIsFromMe = false, int nInput=0)
{
    balance += nValue;
    static int nextLockTime = 0;
    CMutableTransaction tx;
    tx.nLockTime = nextLockTime++;        // so all transactions get different hashes
    tx.vout.resize(nInput + 1);
    tx.vout[nInput].nValue = nValue;
    if (fIsFromMe) {
        // IsFromMe() returns (GetDebit() > 0), and GetDebit() is 0 if vin.empty(),
        // so stop vin being empty, and cache a non-zero Debit to fake out IsFromMe()
        tx.vin.resize(1);
    }
    std::unique_ptr<CWalletTx> wtx = MakeUnique<CWalletTx>(&testWallet, MakeTransactionRef(std::move(tx)));
    if (fIsFromMe)
    {
        wtx->m_amounts[CWalletTx::DEBIT].Set(ISMINE_SPENDABLE, 1);
    }
    COutput output(wtx.get(), nInput, nAge, true /* spendable */, true /* solvable */, true /* safe */);
    vCoins.push_back(output);
    testWallet.AddToWallet(*wtx.get());
    wtxn.emplace_back(std::move(wtx));
}

static void empty_wallet(void)
{
    vCoins.clear();
    wtxn.clear();
    balance = 0;
}

static bool equal_sets(CoinSet a, CoinSet b)
{
    std::pair<CoinSet::iterator, CoinSet::iterator> ret = mismatch(a.begin(), a.end(), b.begin());
    return ret.first == a.end() && ret.second == b.end();
}

static CAmount make_hard_case(int utxos, std::vector<CInputCoin>& utxo_pool)
{
    utxo_pool.clear();
    CAmount target = 0;
    for (int i = 0; i < utxos; ++i) {
        target += (CAmount)1 << (utxos+i);
        add_coin((CAmount)1 << (utxos+i), 2*i, utxo_pool);
        add_coin(((CAmount)1 << (utxos+i)) + ((CAmount)1 << (utxos-1-i)), 2*i + 1, utxo_pool);
    }
    return target;
}

inline std::vector<OutputGroup>& GroupCoins(const std::vector<CInputCoin>& coins)
{
    static std::vector<OutputGroup> static_groups;
    static_groups.clear();
    for (auto& coin : coins) static_groups.emplace_back(coin, 0, true, 0, 0);
    return static_groups;
}

inline std::vector<OutputGroup>& GroupCoins(const std::vector<COutput>& coins)
{
    static std::vector<OutputGroup> static_groups;
    static_groups.clear();
    for (auto& coin : coins) static_groups.emplace_back(coin.GetInputCoin(), coin.nDepth, coin.tx->m_amounts[CWalletTx::DEBIT].m_cached[ISMINE_SPENDABLE] && coin.tx->m_amounts[CWalletTx::DEBIT].m_value[ISMINE_SPENDABLE] == 1 /* HACK: we can't figure out the is_me flag so we use the conditions defined above; perhaps set safe to false for !fIsFromMe in add_coin() */, 0, 0);
    return static_groups;
}

// Branch and bound coin selection tests
BOOST_AUTO_TEST_CASE(bnb_search_test)
{

    LOCK(testWallet.cs_wallet);

    // Setup
    std::vector<CInputCoin> utxo_pool;
    CoinSet selection;
    CoinSet actual_selection;
    CAmount value_ret = 0;
    CAmount not_input_fees = 0;

    /////////////////////////
    // Known Outcome tests //
    /////////////////////////

    // Empty utxo pool
    BOOST_CHECK(!SelectCoinsBnB(GroupCoins(utxo_pool), 1 * CENT, 0.5 * CENT, selection, value_ret, not_input_fees));
    selection.clear();

    // Add utxos
    add_coin(1 * CENT, 1, utxo_pool);
    add_coin(2 * CENT, 2, utxo_pool);
    add_coin(3 * CENT, 3, utxo_pool);
    add_coin(4 * CENT, 4, utxo_pool);

    // Select 1 Cent
    add_coin(1 * CENT, 1, actual_selection);
    BOOST_CHECK(SelectCoinsBnB(GroupCoins(utxo_pool), 1 * CENT, 0.5 * CENT, selection, value_ret, not_input_fees));
    BOOST_CHECK(equal_sets(selection, actual_selection));
    BOOST_CHECK_EQUAL(value_ret, 1 * CENT);
    actual_selection.clear();
    selection.clear();

    // Select 2 Cent
    add_coin(2 * CENT, 2, actual_selection);
    BOOST_CHECK(SelectCoinsBnB(GroupCoins(utxo_pool), 2 * CENT, 0.5 * CENT, selection, value_ret, not_input_fees));
    BOOST_CHECK(equal_sets(selection, actual_selection));
    BOOST_CHECK_EQUAL(value_ret, 2 * CENT);
    actual_selection.clear();
    selection.clear();

    // Select 5 Cent
    add_coin(3 * CENT, 3, actual_selection);
    add_coin(2 * CENT, 2, actual_selection);
    BOOST_CHECK(SelectCoinsBnB(GroupCoins(utxo_pool), 5 * CENT, 0.5 * CENT, selection, value_ret, not_input_fees));
    BOOST_CHECK(equal_sets(selection, actual_selection));
    BOOST_CHECK_EQUAL(value_ret, 5 * CENT);
    actual_selection.clear();
    selection.clear();

    // Select 11 Cent, not possible
    BOOST_CHECK(!SelectCoinsBnB(GroupCoins(utxo_pool), 11 * CENT, 0.5 * CENT, selection, value_ret, not_input_fees));
    actual_selection.clear();
    selection.clear();

    // Select 10 Cent
    add_coin(5 * CENT, 5, utxo_pool);
    add_coin(4 * CENT, 4, actual_selection);
    add_coin(3 * CENT, 3, actual_selection);
    add_coin(2 * CENT, 2, actual_selection);
    add_coin(1 * CENT, 1, actual_selection);
    BOOST_CHECK(SelectCoinsBnB(GroupCoins(utxo_pool), 10 * CENT, 0.5 * CENT, selection, value_ret, not_input_fees));
    BOOST_CHECK(equal_sets(selection, actual_selection));
    BOOST_CHECK_EQUAL(value_ret, 10 * CENT);
    actual_selection.clear();
    selection.clear();

    // Negative effective value
    // Select 10 Cent but have 1 Cent not be possible because too small
    add_coin(5 * CENT, 5, actual_selection);
    add_coin(3 * CENT, 3, actual_selection);
    add_coin(2 * CENT, 2, actual_selection);
    BOOST_CHECK(SelectCoinsBnB(GroupCoins(utxo_pool), 10 * CENT, 5000, selection, value_ret, not_input_fees));
    BOOST_CHECK_EQUAL(value_ret, 10 * CENT);
    // FIXME: this test is redundant with the above, because 1 Cent is selected, not "too small"
    // BOOST_CHECK(equal_sets(selection, actual_selection));

    // Select 0.25 Cent, not possible
    BOOST_CHECK(!SelectCoinsBnB(GroupCoins(utxo_pool), 0.25 * CENT, 0.5 * CENT, selection, value_ret, not_input_fees));
    actual_selection.clear();
    selection.clear();

    // Iteration exhaustion test
    CAmount target = make_hard_case(17, utxo_pool);
    BOOST_CHECK(!SelectCoinsBnB(GroupCoins(utxo_pool), target, 0, selection, value_ret, not_input_fees)); // Should exhaust
    target = make_hard_case(14, utxo_pool);
    BOOST_CHECK(SelectCoinsBnB(GroupCoins(utxo_pool), target, 0, selection, value_ret, not_input_fees)); // Should not exhaust

    // Test same value early bailout optimization
    utxo_pool.clear();
    add_coin(7 * CENT, 7, actual_selection);
    add_coin(7 * CENT, 7, actual_selection);
    add_coin(7 * CENT, 7, actual_selection);
    add_coin(7 * CENT, 7, actual_selection);
    add_coin(2 * CENT, 7, actual_selection);
    add_coin(7 * CENT, 7, utxo_pool);
    add_coin(7 * CENT, 7, utxo_pool);
    add_coin(7 * CENT, 7, utxo_pool);
    add_coin(7 * CENT, 7, utxo_pool);
    add_coin(2 * CENT, 7, utxo_pool);
    for (int i = 0; i < 50000; ++i) {
        add_coin(5 * CENT, 7, utxo_pool);
    }
    BOOST_CHECK(SelectCoinsBnB(GroupCoins(utxo_pool), 30 * CENT, 5000, selection, value_ret, not_input_fees));
    BOOST_CHECK_EQUAL(value_ret, 30 * CENT);
    BOOST_CHECK(equal_sets(selection, actual_selection));

    ////////////////////
    // Behavior tests //
    ////////////////////
    // Select 1 Cent with pool of only greater than 5 Cent
    utxo_pool.clear();
    for (int i = 5; i <= 20; ++i) {
        add_coin(i * CENT, i, utxo_pool);
    }
    // Run 100 times, to make sure it is never finding a solution
    for (int i = 0; i < 100; ++i) {
        BOOST_CHECK(!SelectCoinsBnB(GroupCoins(utxo_pool), 1 * CENT, 2 * CENT, selection, value_ret, not_input_fees));
    }

    // Make sure that effective value is working in SelectCoinsMinConf when BnB is used
    CoinSelectionParams coin_selection_params_bnb(true, 0, 0, CFeeRate(3000), 0);
    CoinSet setCoinsRet;
    CAmount nValueRet;
    bool bnb_used;
    empty_wallet();
    add_coin(1);
    vCoins.at(0).nInputBytes = 40; // Make sure that it has a negative effective value. The next check should assert if this somehow got through. Otherwise it will fail
    BOOST_CHECK(!testWallet.SelectCoinsMinConf( 1 * CENT, filter_standard, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params_bnb, bnb_used));

    // Make sure that we aren't using BnB when there are preset inputs
    empty_wallet();
    add_coin(5 * CENT);
    add_coin(3 * CENT);
    add_coin(2 * CENT);
    CCoinControl coin_control;
    coin_control.fAllowOtherInputs = true;
    coin_control.Select(COutPoint(vCoins.at(0).tx->GetHash(), vCoins.at(0).i));
    BOOST_CHECK(testWallet.SelectCoins(vCoins, 10 * CENT, setCoinsRet, nValueRet, coin_control, coin_selection_params_bnb, bnb_used));
    BOOST_CHECK(!bnb_used);
    BOOST_CHECK(!coin_selection_params_bnb.use_bnb);
}

BOOST_AUTO_TEST_CASE(knapsack_solver_test)
{
    CoinSet setCoinsRet, setCoinsRet2;
    CAmount nValueRet;
    bool bnb_used;

    LOCK(testWallet.cs_wallet);

    // test multiple times to allow for differences in the shuffle order
    for (int i = 0; i < RUN_TESTS; i++)
    {
        empty_wallet();

        // with an empty wallet we can't even pay one cent
        BOOST_CHECK(!testWallet.SelectCoinsMinConf( 1 * CENT, filter_standard, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));

        add_coin(1*CENT, 4);        // add a new 1 cent coin

        // with a new 1 cent coin, we still can't find a mature 1 cent
        BOOST_CHECK(!testWallet.SelectCoinsMinConf( 1 * CENT, filter_standard, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));

        // but we can find a new 1 cent
        BOOST_CHECK( testWallet.SelectCoinsMinConf( 1 * CENT, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 1 * CENT);

        add_coin(2*CENT);           // add a mature 2 cent coin

        // we can't make 3 cents of mature coins
        BOOST_CHECK(!testWallet.SelectCoinsMinConf( 3 * CENT, filter_standard, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));

        // we can make 3 cents of new coins
        BOOST_CHECK( testWallet.SelectCoinsMinConf( 3 * CENT, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 3 * CENT);

        add_coin(5*CENT);           // add a mature 5 cent coin,
        add_coin(10*CENT, 3, true); // a new 10 cent coin sent from one of our own addresses
        add_coin(20*CENT);          // and a mature 20 cent coin

        // now we have new: 1+10=11 (of which 10 was self-sent), and mature: 2+5+20=27.  total = 38

        // we can't make 38 cents only if we disallow new coins:
        BOOST_CHECK(!testWallet.SelectCoinsMinConf(38 * CENT, filter_standard, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        // we can't even make 37 cents if we don't allow new coins even if they're from us
        BOOST_CHECK(!testWallet.SelectCoinsMinConf(38 * CENT, filter_standard_extra, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        // but we can make 37 cents if we accept new coins from ourself
        BOOST_CHECK( testWallet.SelectCoinsMinConf(37 * CENT, filter_standard, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 37 * CENT);
        // and we can make 38 cents if we accept all new coins
        BOOST_CHECK( testWallet.SelectCoinsMinConf(38 * CENT, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 38 * CENT);

        // try making 34 cents from 1,2,5,10,20 - we can't do it exactly
        BOOST_CHECK( testWallet.SelectCoinsMinConf(34 * CENT, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 35 * CENT);       // but 35 cents is closest
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 3U);     // the best should be 20+10+5.  it's incredibly unlikely the 1 or 2 got included (but possible)

        // when we try making 7 cents, the smaller coins (1,2,5) are enough.  We should see just 2+5
        BOOST_CHECK( testWallet.SelectCoinsMinConf( 7 * CENT, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 7 * CENT);
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 2U);

        // when we try making 8 cents, the smaller coins (1,2,5) are exactly enough.
        BOOST_CHECK( testWallet.SelectCoinsMinConf( 8 * CENT, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK(nValueRet == 8 * CENT);
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 3U);

        // when we try making 9 cents, no subset of smaller coins is enough, and we get the next bigger coin (10)
        BOOST_CHECK( testWallet.SelectCoinsMinConf( 9 * CENT, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 10 * CENT);
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1U);

        // now clear out the wallet and start again to test choosing between subsets of smaller coins and the next biggest coin
        empty_wallet();

        add_coin( 6*CENT);
        add_coin( 7*CENT);
        add_coin( 8*CENT);
        add_coin(20*CENT);
        add_coin(30*CENT); // now we have 6+7+8+20+30 = 71 cents total

        // check that we have 71 and not 72
        BOOST_CHECK( testWallet.SelectCoinsMinConf(71 * CENT, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK(!testWallet.SelectCoinsMinConf(72 * CENT, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));

        // now try making 16 cents.  the best smaller coins can do is 6+7+8 = 21; not as good at the next biggest coin, 20
        BOOST_CHECK( testWallet.SelectCoinsMinConf(16 * CENT, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 20 * CENT); // we should get 20 in one coin
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1U);

        add_coin( 5*CENT); // now we have 5+6+7+8+20+30 = 75 cents total

        // now if we try making 16 cents again, the smaller coins can make 5+6+7 = 18 cents, better than the next biggest coin, 20
        BOOST_CHECK( testWallet.SelectCoinsMinConf(16 * CENT, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 18 * CENT); // we should get 18 in 3 coins
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 3U);

        add_coin( 18*CENT); // now we have 5+6+7+8+18+20+30

        // and now if we try making 16 cents again, the smaller coins can make 5+6+7 = 18 cents, the same as the next biggest coin, 18
        BOOST_CHECK( testWallet.SelectCoinsMinConf(16 * CENT, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 18 * CENT);  // we should get 18 in 1 coin
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1U); // because in the event of a tie, the biggest coin wins

        // now try making 11 cents.  we should get 5+6
        BOOST_CHECK( testWallet.SelectCoinsMinConf(11 * CENT, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 11 * CENT);
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 2U);

        // check that the smallest bigger coin is used
        add_coin( 1*COIN);
        add_coin( 2*COIN);
        add_coin( 3*COIN);
        add_coin( 4*COIN); // now we have 5+6+7+8+18+20+30+100+200+300+400 = 1094 cents
        BOOST_CHECK( testWallet.SelectCoinsMinConf(95 * CENT, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 1 * COIN);  // we should get 1 BTC in 1 coin
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1U);

        BOOST_CHECK( testWallet.SelectCoinsMinConf(195 * CENT, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 2 * COIN);  // we should get 2 BTC in 1 coin
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1U);

        // empty the wallet and start again, now with fractions of a cent, to test small change avoidance

        empty_wallet();
        add_coin(MIN_CHANGE * 1 / 10);
        add_coin(MIN_CHANGE * 2 / 10);
        add_coin(MIN_CHANGE * 3 / 10);
        add_coin(MIN_CHANGE * 4 / 10);
        add_coin(MIN_CHANGE * 5 / 10);

        // try making 1 * MIN_CHANGE from the 1.5 * MIN_CHANGE
        // we'll get change smaller than MIN_CHANGE whatever happens, so can expect MIN_CHANGE exactly
        BOOST_CHECK( testWallet.SelectCoinsMinConf(MIN_CHANGE, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, MIN_CHANGE);

        // but if we add a bigger coin, small change is avoided
        add_coin(1111*MIN_CHANGE);

        // try making 1 from 0.1 + 0.2 + 0.3 + 0.4 + 0.5 + 1111 = 1112.5
        BOOST_CHECK( testWallet.SelectCoinsMinConf(1 * MIN_CHANGE, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 1 * MIN_CHANGE); // we should get the exact amount

        // if we add more small coins:
        add_coin(MIN_CHANGE * 6 / 10);
        add_coin(MIN_CHANGE * 7 / 10);

        // and try again to make 1.0 * MIN_CHANGE
        BOOST_CHECK( testWallet.SelectCoinsMinConf(1 * MIN_CHANGE, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 1 * MIN_CHANGE); // we should get the exact amount

        // run the 'mtgox' test (see http://blockexplorer.com/tx/29a3efd3ef04f9153d47a990bd7b048a4b2d213daaa5fb8ed670fb85f13bdbcf)
        // they tried to consolidate 10 50k coins into one 500k coin, and ended up with 50k in change
        empty_wallet();
        for (int j = 0; j < 20; j++)
            add_coin(50000 * COIN);

        BOOST_CHECK( testWallet.SelectCoinsMinConf(500000 * COIN, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 500000 * COIN); // we should get the exact amount
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 10U); // in ten coins

        // if there's not enough in the smaller coins to make at least 1 * MIN_CHANGE change (0.5+0.6+0.7 < 1.0+1.0),
        // we need to try finding an exact subset anyway

        // sometimes it will fail, and so we use the next biggest coin:
        empty_wallet();
        add_coin(MIN_CHANGE * 5 / 10);
        add_coin(MIN_CHANGE * 6 / 10);
        add_coin(MIN_CHANGE * 7 / 10);
        add_coin(1111 * MIN_CHANGE);
        BOOST_CHECK( testWallet.SelectCoinsMinConf(1 * MIN_CHANGE, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 1111 * MIN_CHANGE); // we get the bigger coin
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1U);

        // but sometimes it's possible, and we use an exact subset (0.4 + 0.6 = 1.0)
        empty_wallet();
        add_coin(MIN_CHANGE * 4 / 10);
        add_coin(MIN_CHANGE * 6 / 10);
        add_coin(MIN_CHANGE * 8 / 10);
        add_coin(1111 * MIN_CHANGE);
        BOOST_CHECK( testWallet.SelectCoinsMinConf(MIN_CHANGE, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, MIN_CHANGE);   // we should get the exact amount
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 2U); // in two coins 0.4+0.6

        // test avoiding small change
        empty_wallet();
        add_coin(MIN_CHANGE * 5 / 100);
        add_coin(MIN_CHANGE * 1);
        add_coin(MIN_CHANGE * 100);

        // trying to make 100.01 from these three coins
        BOOST_CHECK(testWallet.SelectCoinsMinConf(MIN_CHANGE * 10001 / 100, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, MIN_CHANGE * 10105 / 100); // we should get all coins
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 3U);

        // but if we try to make 99.9, we should take the bigger of the two small coins to avoid small change
        BOOST_CHECK(testWallet.SelectCoinsMinConf(MIN_CHANGE * 9990 / 100, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
        BOOST_CHECK_EQUAL(nValueRet, 101 * MIN_CHANGE);
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 2U);
      }

      // test with many inputs
      for (CAmount amt=1500; amt < COIN; amt*=10) {
           empty_wallet();
           // Create 676 inputs (=  (old MAX_STANDARD_TX_SIZE == 100000)  / 148 bytes per input)
           for (uint16_t j = 0; j < 676; j++)
               add_coin(amt);

           // We only create the wallet once to save time, but we still run the coin selection RUN_TESTS times.
           for (int i = 0; i < RUN_TESTS; i++) {
             BOOST_CHECK(testWallet.SelectCoinsMinConf(2000, filter_confirmed, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));

             if (amt - 2000 < MIN_CHANGE) {
                 // needs more than one input:
                 uint16_t returnSize = std::ceil((2000.0 + MIN_CHANGE)/amt);
                 CAmount returnValue = amt * returnSize;
                 BOOST_CHECK_EQUAL(nValueRet, returnValue);
                 BOOST_CHECK_EQUAL(setCoinsRet.size(), returnSize);
             } else {
                 // one input is sufficient:
                 BOOST_CHECK_EQUAL(nValueRet, amt);
                 BOOST_CHECK_EQUAL(setCoinsRet.size(), 1U);
             }
           }
      }

      // test randomness
      {
          empty_wallet();
          for (int i2 = 0; i2 < 100; i2++)
              add_coin(COIN);

          // Again, we only create the wallet once to save time, but we still run the coin selection RUN_TESTS times.
          for (int i = 0; i < RUN_TESTS; i++) {
            // picking 50 from 100 coins doesn't depend on the shuffle,
            // but does depend on randomness in the stochastic approximation code
            BOOST_CHECK(testWallet.SelectCoinsMinConf(50 * COIN, filter_standard, GroupCoins(vCoins), setCoinsRet , nValueRet, coin_selection_params, bnb_used));
            BOOST_CHECK(testWallet.SelectCoinsMinConf(50 * COIN, filter_standard, GroupCoins(vCoins), setCoinsRet2, nValueRet, coin_selection_params, bnb_used));
            BOOST_CHECK(!equal_sets(setCoinsRet, setCoinsRet2));

            int fails = 0;
            for (int j = 0; j < RANDOM_REPEATS; j++)
            {
                // selecting 1 from 100 identical coins depends on the shuffle; this test will fail 1% of the time
                // run the test RANDOM_REPEATS times and only complain if all of them fail
                BOOST_CHECK(testWallet.SelectCoinsMinConf(COIN, filter_standard, GroupCoins(vCoins), setCoinsRet , nValueRet, coin_selection_params, bnb_used));
                BOOST_CHECK(testWallet.SelectCoinsMinConf(COIN, filter_standard, GroupCoins(vCoins), setCoinsRet2, nValueRet, coin_selection_params, bnb_used));
                if (equal_sets(setCoinsRet, setCoinsRet2))
                    fails++;
            }
            BOOST_CHECK_NE(fails, RANDOM_REPEATS);
          }

          // add 75 cents in small change.  not enough to make 90 cents,
          // then try making 90 cents.  there are multiple competing "smallest bigger" coins,
          // one of which should be picked at random
          add_coin(5 * CENT);
          add_coin(10 * CENT);
          add_coin(15 * CENT);
          add_coin(20 * CENT);
          add_coin(25 * CENT);

          for (int i = 0; i < RUN_TESTS; i++) {
            int fails = 0;
            for (int j = 0; j < RANDOM_REPEATS; j++)
            {
                // selecting 1 from 100 identical coins depends on the shuffle; this test will fail 1% of the time
                // run the test RANDOM_REPEATS times and only complain if all of them fail
                BOOST_CHECK(testWallet.SelectCoinsMinConf(90*CENT, filter_standard, GroupCoins(vCoins), setCoinsRet , nValueRet, coin_selection_params, bnb_used));
                BOOST_CHECK(testWallet.SelectCoinsMinConf(90*CENT, filter_standard, GroupCoins(vCoins), setCoinsRet2, nValueRet, coin_selection_params, bnb_used));
                if (equal_sets(setCoinsRet, setCoinsRet2))
                    fails++;
            }
            BOOST_CHECK_NE(fails, RANDOM_REPEATS);
          }
      }

    empty_wallet();
}

BOOST_AUTO_TEST_CASE(ApproximateBestSubset)
{
    CoinSet setCoinsRet;
    CAmount nValueRet;
    bool bnb_used;

    LOCK(testWallet.cs_wallet);

    empty_wallet();

    // Test vValue sort order
    for (int i = 0; i < 1000; i++)
        add_coin(1000 * COIN);
    add_coin(3 * COIN);

    BOOST_CHECK(testWallet.SelectCoinsMinConf(1003 * COIN, filter_standard, GroupCoins(vCoins), setCoinsRet, nValueRet, coin_selection_params, bnb_used));
    BOOST_CHECK_EQUAL(nValueRet, 1003 * COIN);
    BOOST_CHECK_EQUAL(setCoinsRet.size(), 2U);

    empty_wallet();
}

// Tests that with the ideal conditions, the coin selector will always be able to find a solution that can pay the target value
BOOST_AUTO_TEST_CASE(SelectCoins_test)
{
    // Random generator stuff
    std::default_random_engine generator;
    std::exponential_distribution<double> distribution (100);
    FastRandomContext rand;

    // Run this test 100 times
    for (int i = 0; i < 100; ++i)
    {
        empty_wallet();

        // Make a wallet with 1000 exponentially distributed random inputs
        for (int j = 0; j < 1000; ++j)
        {
            add_coin((CAmount)(distribution(generator)*10000000));
        }

        // Generate a random fee rate in the range of 100 - 400
        CFeeRate rate(rand.randrange(300) + 100);

        // Generate a random target value between 1000 and wallet balance
        CAmount target = rand.randrange(balance - 1000) + 1000;

        // Perform selection
        CoinSelectionParams coin_selection_params_knapsack(false, 34, 148, CFeeRate(0), 0);
        CoinSelectionParams coin_selection_params_bnb(true, 34, 148, CFeeRate(0), 0);
        CoinSet out_set;
        CAmount out_value = 0;
        bool bnb_used = false;
        BOOST_CHECK(testWallet.SelectCoinsMinConf(target, filter_standard, GroupCoins(vCoins), out_set, out_value, coin_selection_params_bnb, bnb_used) ||
                    testWallet.SelectCoinsMinConf(target, filter_standard, GroupCoins(vCoins), out_set, out_value, coin_selection_params_knapsack, bnb_used));
        BOOST_CHECK_GE(out_value, target);
    }
}

// emercoin: tests for SelectCoinsDP(), the dynamic programming coin selector.
// SelectCoinsDP() shuffles the coins itself, so each case with a unique answer
// is run RUN_TESTS times to cover different orders.

static bool dp_select(CAmount target, CoinSet& set, CAmount& value)
{
    std::vector<COutput> coins = vCoins;
    bool ok = SelectCoinsDP(coins, target, set, value);
    if (ok) {
        CAmount sum = 0;
        for (const CInputCoin& coin : set)
            sum += coin.effective_value;
        BOOST_CHECK_EQUAL(sum, value);
        BOOST_CHECK_GE(value, target);
    }
    return ok;
}

// Amounts of the coins in the set, sorted.
static std::vector<CAmount> dp_amounts(const CoinSet& set)
{
    std::vector<CAmount> ret;
    for (const CInputCoin& coin : set)
        ret.push_back(coin.effective_value);
    std::sort(ret.begin(), ret.end());
    return ret;
}

static void dp_check(CAmount target, std::vector<CAmount> expected)
{
    std::sort(expected.begin(), expected.end());
    for (int i = 0; i < RUN_TESTS; i++) {
        CoinSet set;
        CAmount value;
        BOOST_REQUIRE(dp_select(target, set, value));
        BOOST_CHECK(dp_amounts(set) == expected);
    }
}

BOOST_AUTO_TEST_CASE(dp_shortcuts)
{
    LOCK(testWallet.cs_wallet);
    CoinSet set;
    CAmount value;

    // No coins
    empty_wallet();
    BOOST_CHECK(!dp_select(COIN, set, value));

    // A coin equal to the target is taken alone
    add_coin(1 * COIN);
    add_coin(2 * COIN);
    add_coin(3 * COIN);
    dp_check(2 * COIN, {2 * COIN});

    // All the coins below target + MIN_CHANGE sum up to the target exactly
    empty_wallet();
    add_coin(1 * COIN);
    add_coin(2 * COIN);
    add_coin(10 * COIN);
    dp_check(3 * COIN, {1 * COIN, 2 * COIN});

    // The small coins are not enough: the smallest coin above target + MIN_CHANGE
    add_coin(20 * COIN);
    dp_check(4 * COIN, {10 * COIN});

    // The small coins are not enough, and there is no large coin
    empty_wallet();
    add_coin(1 * COIN);
    add_coin(2 * COIN);
    BOOST_CHECK(!dp_select(4 * COIN, set, value));

    // Coins received from others need 3 confirmations, our own change needs 1
    empty_wallet();
    add_coin(5 * COIN, 2);
    BOOST_CHECK(!dp_select(5 * COIN, set, value));
    add_coin(5 * COIN, 1, true);
    dp_check(5 * COIN, {5 * COIN});
}

BOOST_AUTO_TEST_CASE(dp_exact_subset)
{
    LOCK(testWallet.cs_wallet);

    // 15 = 3 + 5 + 7 is the only exact subset; 100 is far above the target
    empty_wallet();
    add_coin(3 * COIN);
    add_coin(5 * COIN);
    add_coin(7 * COIN);
    add_coin(11 * COIN);
    add_coin(100 * COIN);
    dp_check(15 * COIN, {3 * COIN, 5 * COIN, 7 * COIN});

    // Many small coins: an exact subset is always found
    empty_wallet();
    for (int i = 1; i <= 40; i++)
        add_coin(i * 7 * CENT);
    for (int i = 0; i < RUN_TESTS; i++) {
        CoinSet set;
        CAmount value;
        BOOST_REQUIRE(dp_select(333 * 7 * CENT, set, value));
        BOOST_CHECK_EQUAL(value, 333 * 7 * CENT);
    }
}

BOOST_AUTO_TEST_CASE(dp_subcent)
{
    LOCK(testWallet.cs_wallet);

    // Carry from the fractions of TX_DP_AMOUNT: 60 + 70 = 130 adds one unit
    empty_wallet();
    add_coin(1000060);
    add_coin(2000070);
    add_coin(4000000);
    dp_check(3000130, {1000060, 2000070});

    // Target fraction <= TX_DP_AMOUNT / 2 rounds down: a sum with a larger
    // fraction in the same unit is accepted, overshoot below one unit
    empty_wallet();
    add_coin(1000037);
    add_coin(2000040);
    add_coin(4000000);
    dp_check(3000050, {1000037, 2000040});

    // 1000010 + 2000010 reaches the target unit, but its fraction 20 is less
    // than 40: the target is rolled back, and 3000045 is taken instead
    empty_wallet();
    add_coin(1000010);
    add_coin(2000010);
    add_coin(3000045);
    dp_check(3000040, {3000045});
}

BOOST_AUTO_TEST_CASE(dp_overshoot)
{
    LOCK(testWallet.cs_wallet);

    // No exact subset for 7: the smallest sum above it is 2 + 6.5
    empty_wallet();
    add_coin(2 * COIN);
    add_coin(4 * COIN);
    add_coin(6 * COIN + COIN / 2);
    dp_check(7 * COIN, {2 * COIN, 6 * COIN + COIN / 2});
}

BOOST_AUTO_TEST_CASE(dp_maxdp)
{
    LOCK(testWallet.cs_wallet);

    // The target needs more than -maxdp (default 128M) units: DP is skipped,
    // and the caller falls back to the other algorithms
    empty_wallet();
    add_coin(7000 * COIN);
    add_coin(7000 * COIN);
    add_coin(7000 * COIN);
    CoinSet set;
    CAmount value;
    BOOST_CHECK(!dp_select(14000 * COIN, set, value));
}

// Is there a subset with a sum in [target, target + TX_DP_AMOUNT)?
static bool dp_brute_near(const std::vector<CAmount>& v, CAmount target)
{
    // sum[m] is the sum of subset m: m without its lowest bit, plus that coin
    std::vector<CAmount> sum(1u << v.size());
    sum[0] = 0;
    for (unsigned m = 1; m < sum.size(); m++) {
        sum[m] = sum[m & (m - 1)] + v[__builtin_ctz(m)];
        if (sum[m] >= target && sum[m] - target < TX_DP_AMOUNT)
            return true;
    }
    return false;
}

BOOST_AUTO_TEST_CASE(dp_random)
{
    LOCK(testWallet.cs_wallet);

    // Random wallets. Coins are whole cents, or have arbitrary fractions of
    // TX_DP_AMOUNT; targets are whole units of TX_DP_AMOUNT.
    // When brute force finds a sum within one unit over the target, DP must
    // find one too, apart from rare misses (about 2% with fractions: the
    // first fraction kept per unit, and the "carma" cut-off): allow 5%.
    for (int fractions = 0; fractions < 2; fractions++) {
        int cases = 0, misses = 0;
        for (int iter = 0; iter < 1000; iter++) {
            empty_wallet();
            std::vector<CAmount> v;
            int n = 4 + InsecureRandRange(11);
            CAmount target = 0;
            for (int i = 0; i < n; i++) {
                CAmount a = (1 + InsecureRandRange(300)) * CENT;
                if (fractions)
                    a += InsecureRandRange(TX_DP_AMOUNT);
                v.push_back(a);
                add_coin(a);
                if (InsecureRandBool())
                    target += a;
            }
            // A subset sum (reachable within one unit), or any amount
            if (iter & 1)
                target = (1 + InsecureRandRange(150 * n)) * CENT;
            target = target / TX_DP_AMOUNT * TX_DP_AMOUNT;
            if (target == 0)
                continue;
            CoinSet set;
            CAmount value;
            bool ok = dp_select(target, set, value);
            if (!dp_brute_near(v, target))
                continue;
            cases++;
            if (!ok || value - target >= TX_DP_AMOUNT)
                misses++;
        }
        BOOST_TEST_MESSAGE("dp_random fractions=" << fractions << ": " << misses << " misses of " << cases);
        BOOST_CHECK(cases > 100);
        BOOST_CHECK(misses * 20 <= cases);
    }
}


// Evil cases for the fractions of TX_DP_AMOUNT: carries, rollbacks, rounding
// of the target in both directions, the first fraction kept per unit.
BOOST_AUTO_TEST_CASE(dp_evil_fractions)
{
    LOCK(testWallet.cs_wallet);

    // Target fraction 87 > 50 rounds up to unit 30001, but the exact sum
    // 1000037 + 2000050 = 3000087 is in unit 30000
    empty_wallet();
    add_coin(1000037);
    add_coin(2000050);
    add_coin(4000013);
    dp_check(3000087, {1000037, 2000050});

    // The same with the largest fraction: target fraction 99
    empty_wallet();
    add_coin(1000049);
    add_coin(2000050);
    add_coin(4000013);
    dp_check(3000099, {1000049, 2000050});

    // Rounded up, and unit 30000 is reached with fraction 60 < 80:
    // 1000030 + 2000030 is short by 20 and must not be taken
    empty_wallet();
    add_coin(1000030);
    add_coin(2000030);
    add_coin(500000);
    dp_check(3000080, {1000030, 2000030, 500000});

    // Fractions one below and exactly at the target fraction, for the largest
    // target fraction rounded down (50) and the smallest rounded up (51)
    // (when the short sum is rolled back, nothing covers the target: DP gives
    // up, and the caller falls back to the other algorithms)
    for (CAmount t : {50, 51}) {
        empty_wallet();
        add_coin(1000000);
        add_coin(2000000 + t - 1);
        add_coin(500000);
        for (int i = 0; i < RUN_TESTS; i++) {
            CoinSet set;
            CAmount value;
            if (dp_select(3000000 + t, set, value))
                BOOST_CHECK(dp_amounts(set) == std::vector<CAmount>({500000, 1000000, 2000000 + t - 1}));
        }
        empty_wallet();
        add_coin(1000000);
        add_coin(2000000 + t);
        add_coin(500000);
        dp_check(3000000 + t, {1000000, 2000000 + t});
    }

    // Two coins in the same unit: 2000049 and 2000050. Whichever comes first
    // keeps the unit (first fraction wins, by design), so 1000000 + 2000050
    // is found only in some orders. Never short in any order.
    empty_wallet();
    add_coin(1000000);
    add_coin(2000049);
    add_coin(2000050);
    for (int i = 0; i < RUN_TESTS; i++) {
        CoinSet set;
        CAmount value;
        BOOST_REQUIRE(dp_select(3000050, set, value));
    }

    // A carry on every addition: twelve coins of i/10 EMC + 99. A subset of
    // k coins has fraction 99 * k: six coins worth 3.6 EMC give 3600594
    // (fraction 94, rounded up, found in the unit below), seven coins worth
    // 3.6 EMC give 3600693 (in the target unit, 99 over). Both are fine.
    empty_wallet();
    for (int i = 1; i <= 12; i++)
        add_coin(i * COIN / 10 + 99);
    for (int i = 0; i < RUN_TESTS; i++) {
        CoinSet set;
        CAmount value;
        BOOST_REQUIRE(dp_select(3600594, set, value));
        BOOST_CHECK_LT(value - 3600594, TX_DP_AMOUNT);
    }

    // Collision storm: 300 equal coins. Every new coin collides with all the
    // sums but the top one. Every k coins exactly.
    for (CAmount v : {33099, 33051, 33050, 33001}) {
        empty_wallet();
        for (int i = 0; i < 300; i++)
            add_coin(v);
        for (int k = 2; k < 300; k += 17) {
            CoinSet set;
            CAmount value;
            BOOST_REQUIRE(dp_select(k * v, set, value));
            BOOST_CHECK_EQUAL(value, k * v);
            BOOST_CHECK_EQUAL(set.size(), (size_t)k);
        }
    }
}

// Random wallets made of the worst fractions, with targets of every fraction,
// against brute force. A selection is always checked to cover the target and
// to sum up to the reported value (dp_select). Misses come from the first
// fraction kept per unit: two subsets in the same unit, the first one has
// too small a fraction. Measured about 4% rounded down, 8% rounded up;
// targets in whole units miss much less (dp_random).
BOOST_AUTO_TEST_CASE(dp_evil_random)
{
    LOCK(testWallet.cs_wallet);

    static const CAmount bad_fractions[] = {0, 1, 2, 49, 50, 51, 98, 99};
    int cases[2] = {0, 0}, misses[2] = {0, 0};
    for (int iter = 0; iter < 3000; iter++) {
        empty_wallet();
        std::vector<CAmount> v;
        int n = 3 + InsecureRandRange(11);
        CAmount subset = 0;
        for (int i = 0; i < n; i++) {
            CAmount a = (1 + InsecureRandRange(iter & 2 ? 30 : 300)) * CENT;
            a += iter & 4 ? bad_fractions[InsecureRandRange(8)] : (CAmount)InsecureRandRange(TX_DP_AMOUNT);
            v.push_back(a);
            add_coin(a);
            if (InsecureRandBool())
                subset += a;
        }
        // A subset sum exactly, or a bit below it, or any amount
        CAmount target;
        switch (iter % 3) {
        case 0:  target = subset; break;
        case 1:  target = subset - InsecureRandRange(TX_DP_AMOUNT); break;
        default: target = InsecureRandRange(subset + 1); break;
        }
        if (target <= 0)
            continue;
        CoinSet set;
        CAmount value;
        bool ok = dp_select(target, set, value);
        for (const CInputCoin& coin : set)
            BOOST_CHECK(std::find(v.begin(), v.end(), coin.effective_value) != v.end());
        if (!dp_brute_near(v, target))
            continue;
        int up = target % TX_DP_AMOUNT > TX_DP_AMOUNT / 2;
        cases[up]++;
        if (!ok || value - target >= TX_DP_AMOUNT)
            misses[up]++;
    }
    for (int up = 0; up < 2; up++) {
        BOOST_TEST_MESSAGE("dp_evil_random rounded " << (up ? "up" : "down") << ": " << misses[up] << " misses of " << cases[up]);
        BOOST_CHECK(cases[up] > 300);
        BOOST_CHECK(misses[up] * 100 <= cases[up] * (up ? 15 : 10));
    }
}

// Many coins, a subset of random size is the target.
static int dp_many_misses(bool fractions)
{
    int misses = 0;
    for (int iter = 0; iter < 50; iter++) {
        empty_wallet();
        CAmount target = 0;
        for (int i = 0; i < 200; i++) {
            CAmount a = (1 + InsecureRandRange(500)) * CENT;
            if (fractions)
                a += InsecureRandRange(TX_DP_AMOUNT);
            add_coin(a);
            if (InsecureRandRange(10) == 0)
                target += a;
        }
        if (target == 0)
            continue;
        CoinSet set;
        CAmount value;
        if (!dp_select(target, set, value) || value - target >= TX_DP_AMOUNT)
            misses++;
    }
    BOOST_TEST_MESSAGE("dp_evil_many fractions=" << fractions << ": " << misses << " misses of 50");
    return misses;
}

BOOST_AUTO_TEST_CASE(dp_evil_many)
{
    LOCK(testWallet.cs_wallet);

    // Whole cents: the sums are dense, DP hits the target
    BOOST_CHECK(dp_many_misses(false) <= 1);
    // Fractions and a target with a fraction: the reachable units near the
    // target form a sparse grid (cents x carries), and "carma" stops each
    // scan after the collisions near the top, so the grid is filled only in
    // part. Measured: about 10-15% misses here; with 400 coins 20-30%, and
    // about 2% with no "carma" limit. A trade-off for speed.
    BOOST_CHECK(dp_many_misses(true) <= 20);
}

BOOST_AUTO_TEST_SUITE_END()
