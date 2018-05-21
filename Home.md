#include "phase1.h"
#include "phasex.h"
#include "utils.h"
#include "natt.h"
#include "x4/crypto/hmac.h"
#include "x4/core/bswap.h"

static bval _compute_skeyid_psk(x4s_ike_phase1 * s1);
static bval _process_hash(x4s_ike_phase1 * s1, x4s_ike_payload * hash);

/*Aggresive mode, 1st mesage, r < HDR, SA, KE, Ni, IDii*/
bval x4_ike_a_recive1(x4s_ike_exchange * xchg)
{
	/*получение сообщение*/
	x4s_ike_phase1  * s1 = (x4_assert(xchg && xchg->modedata), xchg->modedata);
	x4s_ike_message * m = &xchg->in.msg;
	x4s_ike_payload * sa = m->by_type[x4c_ike_pt_sa],
		*ke = m->by_type[x4c_ike_pt_ke],
		*ni = m->by_type[x4c_ike_pt_nonce],
		*id = m->by_type[x4c_ike_pt_id];

	/*копирование в память атрибуты*/
	x4_memmove(s1->cr, m->hdr->cr, 8);
	x4_buf_assignb(&s1->data.idi, &id->body);
	x4_buf_assignb(&s1->data.ni, &ni->body);
	x4_buf_assignb(&s1->data.ke.gy, &ke->body);

	/* Вычисление секретного ключа DH и SKEYID */
	if (!x4_dh_complete(&s1->data.ke))
		return x4_warn("a_recv2_psk: failed to compute DH secret\n"), bfalse;

	if (!_compute_skeyid_psk(s1))
	{
		x4_ike_exchange_die(xchg);
		return x4_warn("a_recv2_psk: failed to compute skeyid\n"), bfalse;
	}

	if (!x4_natt_process_natd(s1))
		return x4_warn("a_recv2_psk: unexpected/missing NATD payloads\n"), bfalse;

	/* process ID payload */
	if (!_process_idr(s1))
		return bfalse;

	return btrue;
}

/*Aggresive mode, 2nd mesage, r > HDR, SA, KE, Nr, IDir, HASH_R*/
bval x4_ike_a_send2(x4s_ike_exchange * xchg)
{
	x4s_ike_phase1 * s1 = (x4_assert(xchg && xchg->modedata), xchg->modedata);
	uint8 hv[x4c_hash_max];

	/* format ID payload */
	s1->data.idr = x4_ike_link_to_id(&s1->link, btrue);

	/*  */
	x4_ike_message_create(&xchg->out.pkt, s1->ci, s1->cr, xchg->et, 0);
	x4_ike_message_appendb(&xchg->out.pkt, x4c_ike_pt_sa, &s1->sa.raw);
	x4_ike_message_appendb(&xchg->out.pkt, x4c_ike_pt_ke, &s1->data.ke.gx);
	x4_ike_message_appendb(&xchg->out.pkt, x4c_ike_pt_nonce, &s1->data.nr);
	x4_ike_message_appendb(&xchg->out.pkt, x4c_ike_pt_id, &s1->data.idr);
	x4_ike_compute1_hashr(s1, hv);
	x4_ike_message_appendb(&xchg->out.pkt, x4c_ike_pt_hash, hv, s1->sa.hasher->hlen);

	return x4_ike_exchange_send(xchg, 0);
}

/*Aggresive mode, 3rd mesage, r < HASH_I*/
bval x4_ike_a_send2(x4s_ike_exchange * xchg)
{
	x4s_ike_phase1  * s1 = (x4_assert(xchg && xchg->modedata), xchg->modedata);
	x4s_ike_message * m = &xchg->in.msg;
	x4s_ike_payload * hash = m->by_type[x4c_ike_pt_hash];

	/* verify HASH */
	if (!_process_hash(s1, hash))
		return bfalse;
}



/*локальные методы*/
/* ID */
bval _compute_skeyid_psk(x4s_ike_phase1 * s1)
{
	x4s_buf psk = { 0 };
	x4s_hasher * h;
	size_t hlen;

	x4_assert(s1);

	/* query preshared secret */
	psk = s1->cb->ph1_get_psk(s1->xchg.userdata);
	if (!psk.len)
		return x4_logf(x4c_l_error, "m_recv4_psk: no preshared secret\n"),
		bfalse;

	/*  */
	hlen = s1->sa.hasher->hlen;

	h = x4_hmacb(s1->sa.hasher, &psk);
	x4_buf_free(&psk);
	x4_assert(h);

	x4_buf_resize(&s1->data.skeyid, hlen);
	x4_hasher_updateb(h, &s1->data.ni);
	x4_hasher_updateb(h, &s1->data.nr);
	x4_hasher_completeb(h, &s1->data.skeyid);

	return btrue;
}
/* вычисление хэша */
bval _process_hash(x4s_ike_phase1 * s1, x4s_ike_payload * hash)
{
	size_t    hlen;
	uint8     hv[x4c_hash_max];

	/*  */
	x4_assert(s1 && hash);

	/* verify HASH */
	hlen = s1->sa.hasher->hlen;

	if (hash->body.len != hlen)
		return x4_warn("m_recvx_psk: invalid hash len\n"), bfalse;

	x4_ike_compute1_hashr(s1, hv);

	if (x4_memcmp(hv, hash->body.data, hlen))
		return x4_logf(x4c_l_error, "m_recvx_psk: invalid hash_r\n"), bfalse;

	return btrue;
}