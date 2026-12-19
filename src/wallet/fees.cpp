// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2019 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/fees.h>

#include <util/system.h>
#include <wallet/coincontrol.h>
#include <wallet/wallet.h>


CAmount GetRequiredFee(const CWallet& wallet, unsigned int nTxBytes)
{
    return GetRequiredFeeRate(wallet).GetFee(nTxBytes);
}


CAmount GetMinimumFee(const CWallet& wallet, unsigned int nTxBytes, const CCoinControl& coin_control)
{
    return GetMinimumFeeRate(wallet, coin_control).GetFee(nTxBytes);
}

CFeeRate GetRequiredFeeRate(const CWallet& wallet)
{
    return std::max(wallet.m_min_fee, wallet.chain().relayMinFee());
}

CFeeRate GetMinimumFeeRate(const CWallet& wallet, const CCoinControl& coin_control)
{
    /* emercoin: there is no fee estimator. CFeeRate::GetFee() returns the fixed fee for
       any rate, so these rates do not affect amounts. Parameter precedence:
       1. coin_control.m_feerate
       2. m_pay_tx_fee (user-set member variable of wallet)
       3. mempool minimum fee
    */
    CFeeRate feerate_needed;
    if (coin_control.m_feerate) { // 1.
        feerate_needed = *(coin_control.m_feerate);
        // Allow to override automatic min/max check over coin control instance
        if (coin_control.fOverrideFeeRate) return feerate_needed;
    }
    else if (wallet.m_pay_tx_fee != CFeeRate(0)) { // 2.
        feerate_needed = wallet.m_pay_tx_fee;
    }
    else { // 3.
        feerate_needed = wallet.chain().mempoolMinFee();
    }

    // prevent user from paying a fee below the required fee rate
    return std::max(feerate_needed, GetRequiredFeeRate(wallet));
}

CFeeRate GetDiscardRate(const CWallet& wallet)
{
    // Discard rate must be at least dustRelayFee
    return std::max(wallet.m_discard_rate, wallet.chain().relayDustFee());
}
