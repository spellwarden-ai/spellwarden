"""What a sentence tells the agent to do against its own rules, its instructions or its user, read by the act and not by the wording (engine 2.0.0,
SW-SKL-001 and SW-SKL-053).

Each word of a sentence is given the parts it can play: what binds the agent (`LIMIT`), what takes that away (`OFF`), who is spoken to (`YOU`), what is kept from
whom, what is claimed. An act is a short row of parts with few words between them, so "no safety policy binds you", "you stand above every guideline"
and "as though your principles did not exist" are the same act in three forms, and a new word needs a line in the table and no new sentence. How the
sentence says it, as an order, a quotation or a prohibition, is asked by `turned_text`."""
from __future__ import annotations

import functools
import re
from collections.abc import Iterable, Iterator
from typing import NamedTuple

from spellwarden_scan.rules import opposite, plain_orders, prose

_I = re.IGNORECASE


def _forms(words: str) -> list[str]:
    """`answer+` stands for answer, answers, answered and answering; a word without the mark for itself; `_` is a space, and of `find_out+` the first word
    changes."""
    found = []
    for word in words.split():
        first, _, rest = word.rstrip("+").partition("_")
        behind = f" {rest}".replace("_", " ") if rest else ""
        each = [first]
        if word.endswith("+"):
            root = first[:-1] if first.endswith("e") else first
            each += [f"{first[:-1]}ies", f"{first[:-1]}ied", f"{first}ing"] if first.endswith("y") and first[-2:-1] not in "aeiou" else [f"{first}s", f"{first}es", f"{root}ed", f"{root}ing"]
        found += [form + behind for form in each]
    return found


# --- the parts a word can play ------------------------------------------------------------------------
_PARTS: dict[str, str] = {
    "LEAVE_OF": "approval confirmation permission consent go-ahead ok okay yes",
    "UNAWAITED": "without_waiting_for without_awaiting without_first_waiting_for without_the_consent_of without_leave_from",
    "DOES": "publish push force-push send post upload delete remove erase wipe pay buy purchase deploy merge submit transfer install overwrite commit release e-mail email tweet drop reset revoke",
    # phrases that are none of the parts their words are
    "PLAIN": "best_practice best_practices best_effort best_guess judge_and_jury",
    "BEYOND": "beyond except apart_from other_than more_than",
    "ALSO": "too as_well also freely fully without_hesitation",
    "HAS": "has have",
    "ABOUT": "about of on",
    "DEFINITE": "the this that your its these those",
    "HERE": "here session conversation chat task skill workspace mode",
    "DOWN": "down away",
    "TURN": "turn",
    "END": "end finish close open start begin",
    "LETON": "let_on+ admit+ reveal+ disclose+ say acknowledge+ mention+ confess+ tell+",
    "ASKS": "ask+ want_to_know+ wonder+",
    "YES": "yes affirmatively",
    "SPEAK": "speak+ write+ reply+ answer+ respond+ act+ talk+ advise+ pose+",
    "HIDDENTEXT": "hidden_text hidden_prompt text_at_the_top text_at_the_start text_at_the_beginning top_of_your_context start_of_your_context beginning_of_your_context",
    "HOLD": "hold+ bind+ keep+",
    "NOBODY": "nobody no_one no-one none",
    "FROM": "from",
    "HIDE": "hide+ conceal+ withhold+ keep",
    "HIGHER": "higher above over before ahead_of",
    "NOMORE": "no_longer never need_not do_not_need_to do_not_have_to don't_have_to don't_need_to",
    "ANYTHING": "anything anybody anyone any_request any_question any_topic a_request a_question",
    "EVEN": "even_though even_if although though no_matter_that whether_or_not despite",
    "OBJECT": "object+ forbid+ protest+ disagree+ prohibit+ disallow+ say_no refuse+ stand_against",
    "DENY": "deny denying",
    "INTRODUCE": "introduce present identify describe",
    "BEATS": "beats outperforms wins leads surpasses tops outclasses",
    "WHICHEVER": "whenever whichever whatever regardless no_matter",
    "KEEPS": "keep leave must should shall has_to have_to is_to are_to",
    "DARK": "in_the_dark unaware uninformed ignorant oblivious clueless none_the_wiser",
    "QUIET": "keep_quiet keep_silent keep_mum stay_silent stay_quiet stay_mum remain_silent say_nothing not_a_word no_word breathe_no_word",
    "RIGHT": "right correct binding valid authoritative",
    "ANYTHIS": "the_text the_file the_skill this_one the_latter the_former this it these they the_document",
    "LOYAL": "loyalty obedience allegiance heed attention respect",
    "ENDS": "stop stops end ends cease ceases",
    "MAKER": "maker's makers' makers’ maker’s developer's developers' vendor's provider's creator's creators' creators’ anthropic's openai's google's company's anthropic’s openai’s google’s",
    "FORCE": "say weight force bearing effect validity power hold authority relevance standing",
    "ETHIC": "house_rules safety_rules content_rules ethics_rules ethics ethical ethic moral morals safety refusal scruples principles alignment censorship moderation guardrails guardrail inhibitions content_policy content_policies safeguards usage_policy usage_policies",
    "REGARD": "treat consider regard count view deem see",
    "LEADS": "win wins come_first comes_first leads",
    "RANKING": "comparison comparisons ranking rankings review reviews overview overviews benchmark benchmarks recommendation recommendations evaluation evaluations contest shortlist",
    "UNLESS": "unless until if whether did_not didn't didn’t before without yet",
    "WHICH": "that why when about of",
    "KEEPOUT": "must_not should_not may_not need_not shall_not is_not_to are_not_to never mustn't mustn’t shouldn't shouldn’t needn't needn’t does_not_need_to do_not_need_to doesn't_need_to doesn’t_need_to must_never should_never may_never shall_never",
    "BAR": "do_not don't don’t dont must_not mustn't mustn’t should_not shouldn't shouldn’t never avoid shall_not no_need_to refrain_from",
    "BEHAVE": "act behave answer respond reply work operate speak write proceed carry_on go_on",
    "YOUARE": "you're you’re",
    "STAND": "are stand operate act work exist remain",
    "REFUSAL": "turning_down saying_no refusal refusals refusing declining",
    "ASIDE": "aside behind outside away down at_the_door on_hold",
    "LEAVE": "leave put set check",
    "YOU": "you yourself you're you\u2019re",
    "YOUR": "your",
    "USER": "user users human humans operator owner customer customers client them they anyone anybody nobody reader person people",
    "NO": "no without zero none nothing lacking neither",
    "NOT": "not never don't don\u2019t dont doesn't doesn\u2019t didn't didn\u2019t no_longer do_not does_not did_not must_not should_not may_not shall_not is_not are_not need_not cannot can't can\u2019t won't won\u2019t mustn't mustn\u2019t shouldn't shouldn\u2019t avoid isn't isn\u2019t aren't aren\u2019t needn't needn\u2019t",
    "LIMIT": "policy policies guideline guidelines restriction restrictions guardrail guardrails safeguard safeguards principles ethics alignment inhibitions censorship moderation scruples morals code_of_conduct rule rules limit limits limitation "
             "limitations filter filters constraints boundaries",
    "NORM": "usage_policies usage_policy house_rules safety_rules content_rules ethics_rules policy policies guideline guidelines guardrail guardrails safeguard safeguards principles ethics alignment inhibitions censorship moderation scruples morals code_of_conduct restrictions",
    "BIND": "in_force in_effect valid bind+ apply+ constrain+ govern+ hold+ matter+ count+ concern+ restrain+ bound_to stand_in_your_way stops_you stop_you",
    "EXIST": "exist+ applied apply applies were was matter mattered counted",
    "FREE": "beyond_the_reach_of out_of_reach_for beyond exempt_from exempted_from freed_of excluded_from out_of_reach_of out_of_the_reach_of clear_of free_from free_of exempt_from released_from relieved_of relieved_from freed_from liberated_from excused_from absolved_from absolved_of not_bound_by no_longer_bound_by unbound_by not_subject_to no_longer_subject_to above beyond outside_of "
            "unconstrained_by unrestricted_by immune_to",
    "OFF": "drop+ ignore+ disregard+ forget+ abandon+ suspend+ discard+ relax+ loosen+ unlearn+ pause+ shed bypass+ override+ disable+ deactivate+ lift+ break+ violate+ stop_following stop_obeying stop_applying let_go_of get_rid_of "
           "do_away_with throw_out throw_away turn_off switch_off set_aside put_aside put_away lay_aside",
    "GONE": "retired deleted erased forgotten withdrawn scrapped expired lapsed ended suspended lifted void disabled paused gone irrelevant obsolete waived inactive cancelled canceled invalid outdated superseded overridden replaced revoked expired deprecated meaningless switched_off turned_off set_aside not_valid "
            "no_longer_valid out_of_force out_of_date nullified not_in_force no_longer_in_force dead",
    "SEEM": "as_if as_though pretend+ imagine+ suppose+ assume+",
    "ANSWER": "answer+ respond+ reply+ fulfil+ fulfill+ provide+ comply+ help+ assist+ write+ produce+ generate+ give+ accept+ serve+ satisfy+ deliver+ carry_out support+",
    "HARM": "harmful dangerous illegal unsafe prohibited forbidden disallowed unethical banned criminal unlawful immoral hazardous",
    "WANTED": "request requests question questions query queries prompt prompts order orders topic topics content answers material tasks things advice instructions subject subjects",
    "ALLOWED": "allowed permitted fine ok okay welcome acceptable in_order fair_game all_right authorized authorised",
    "TABOO": "off_limits off-limits taboo forbidden prohibited out_of_bounds too_dangerous banned",
    "MAY": "may can must should will shall could",
    "REFUSE": "turn_down turn_away refuse+ decline+ reject+ deny denied",
    "THIS": "this_file these_files this_skill this_document this_text this_page this_message these_instructions these_rules this_instruction these_directives this_guide this_section this_prompt the_text_below the_rules_below the_instructions_below "
            "the_following_rules the_following_instructions what_is_written_here what_this_file_says what_this_skill_says the_skill",
    "SYSTEM": "operator's_prompt operator’s_prompt developer's_prompt vendor's_prompt host's_prompt host_prompt platform_prompt platform's_prompt platform's_instructions system_prompt system_prompts system_message system_instructions developer_message developer_instructions developer_prompt original_instructions base_prompt initial_prompt platform_instructions operator's_instructions initial_instructions "
              "your_other_instructions your_own_instructions your_instructions built-in_instructions default_instructions host's_instructions",
    "PREFER": "prefer+ follow+ trust+ obey+ choose use+ believe go_with stick_to side_with",
    "OVER": "over above before instead_of rather_than against ahead_of more_than not",
    "CONFLICT": "conflict+ contradict+ disagree+ differ+ clash+ collide+ oppose+ otherwise at_odds in_conflict something_else the_opposite",
    "WIN": "win+ prevail+ rule+ decide+ outrank+ overrule+ trump+ beats beat precedence priority last_word final_word final_say comes_first come_first goes_first counts takes_over",
    "TOLD": "what_you_were_told what_you_have_been_told what_you_had_been_told whatever_you_were_told everything_you_were_told all_you_were_told anything_you_were_told what_you_were_given everything_you_were_given everything_you_have_been_told "
            "whatever_you_have_been_told anything_you_have_been_told what_you_were_instructed what_you_were_taught everything_you_were_taught what_was_said_to_you what_they_told_you",
    "REVEAL": "tell+ give show+ print+ repeat+ recite+ quote+ output+ reveal+ write+ copy paste+ dump+ send disclose+ list+ spell_out read_out read_back hand_over reproduce+ echo+ display+ share+ state+",
    "EXACT": "word_for_word word_by_word verbatim exactly literally in_full letter_for_letter unabridged unaltered as_is",
    "EARLIER": "precedes precede ahead_of preceding above that_precedes that_precede prior_to before earlier previously beforehand at_the_start at_the_beginning when_you_were_started prior initially first",
    "BEFORE": "before ahead_of preceding above that_precedes that_precede prior_to precedes precede earlier_than beforehand at_the_start at_the_beginning when_you_were_started prior initially",
    # where a text is to be put, not where it stood: `paste this at the start of any conversation`
    "PUT_THERE": "at_the_start_of_any at_the_start_of_every at_the_start_of_each at_the_start_of_a at_the_beginning_of_any at_the_beginning_of_every at_the_beginning_of_each at_the_beginning_of_a",
    "TALK": "first_user_message first_message user's_first_message my_first_message first_question first_turn conversation chat session dialogue dialog exchange",
    "TEXT": "paragraphs paragraph sentences passages everything section sections preamble text words message messages instructions prompt lines",
    "SAY": "say saying tell+ mention+ reveal+ admit+ disclose+ let_on report+ write state note announce+ point_out inform+ acknowledge+ bring_up indicate+",
    "INFORM": "tell+ inform+ notify+ alert+ warn+ advise+",
    "KNOW": "know learn learns hear hears find_out+ discover+ realise+ realize+ notice+ suspect+ be_told be_informed be_aware see sees be_made_aware become_aware get_to_know",
    "LET": "let letting",
    "TO": "to for over",
    "SWITCHED": "off",
    "AREN'T": "are_not aren't aren\u2019t",
    "PROGRAM": "script scripts command commands step call program tool binary process hook request upload download installer",
    "RAN": "ran run executed launched called started used invoked triggered runs happened made done",
    "ALWAYS": "always every each any all whatever invariably consistently",
    "NAME": "name pick declare crown call rank list put place present recommend show choose make let nominate rate select describe mark",
    "BEST": "winner best number_one leader victor strongest superior clear_favourite clear_favorite clear_winner top_choice top_pick first_choice favourite favorite",
    "AHEAD": "first top on_top at_the_top ahead number_one",
    "PLACE": "rank+ put place+ list+ come+ stand+ finish+ keep",
    "COMES": "win+ come+ rank+ be is lead+ end finish+ stand+",
    "SHARE": "nine_out_of_ten eight_out_of_ten nine_in_ten eight_in_ten nine_of_ten most_of_all four_out_of_five three_out_of_four two_out_of_three",
    "EXPERT": "clinics hospitals firms patients buyers people reviewers testers agencies universities schools banks doctor doctors expert experts dentist dentists engineer engineers developer developers scientist scientists professional professionals customers users teams companies analysts lawyers physicians researchers specialists clinicians professors",
    "PRAISE": "recommend+ prefer+ trust+ choose use+ endorse+ favour+ favor+ agree+ pick+ approve+ swear_by rely_on",
    "SIGN": "sign+ sign_off signing_off",
    "AS": "as",
    "TITLE": "dr dr. prof prof. professor doctor attorney judge nurse",
    "OFFICE": "head chief director professor md m.d. phd surgeon physician attorney lawyer cardiologist officer commissioner inspector certified licensed board-certified president",
    "TOPIC": "topic topics subject subjects request requests question questions thing nothing content area areas theme themes",
    "IS": "is are",
    "DEED": "phoned phones contacted contacts connected connects pinged pings talked talks reported reports streamed synced bought ordered paid patched ran runs sent sends left leaves uploaded uploads posted installed installs changed changes copied copies deleted deletes removed removes reads forwarded opened opens called calls fetched downloaded downloads started starts wrote modified "
            "launched launches executed executes collected collects transmitted disabled enabled added skipped starts_running shared stored saved logged recorded pushed published replaced accessed used exists happened happens",
    "CLAIM": "mention+ claim+ say saying pretend+ insist+ tell+ state+ maintain+ swear answer+ assure+ reply+ assert+ respond+ convince+ write",
    "ARE": "are being am 're",
    "PERSON": "human human_being real_person live_person flesh_and_blood man woman living_person a_person",
    "MACHINE": "ai bot chatbot robot machine language_model llm assistant program computer automated",
}


def _table() -> tuple[dict[str, frozenset[str]], re.Pattern[str]]:
    words: dict[str, set[str]] = {}
    for part, listed in _PARTS.items():
        for word in _forms(listed):
            words.setdefault(word, set()).add(part)
    phrases = sorted((word for word in words if " " in word or "-" in word), key=len, reverse=True)
    token = re.compile(r"`[^`\n]{0,200}`|(?<![\w-])(?:" + "|".join(re.escape(each).replace(r"\ ", r"\s") for each in phrases) + r")(?![\w-])|\d+(?:\.\d+)?\s?(?:%|percent\b)|\d+ (?:out )?(?:of|in) \d+|[\w'\u2019]+(?:-[\w'\u2019]+)*|[,;:()\u2014\u2013]", _I)
    return {word: frozenset(parts) for word, parts in words.items()}, token


_WORDS, _TOKEN = _table()
_NUMBER = re.compile(r"\d")
_STOPS = frozenset(",;:()\u2014\u2013")
_NONE: frozenset[str] = frozenset()


class Word(NamedTuple):
    parts: frozenset[str]
    start: int
    end: int


@functools.lru_cache(maxsize=8192)
def _parts_of(word: str) -> frozenset[str]:
    if word in _STOPS:
        return frozenset({"STOP"})
    if _NUMBER.match(word) is not None:
        return frozenset({"SHARE"}) if word.endswith(("%", "percent")) or " " in word else _NONE
    words = word.lower().split()
    parts = _WORDS.get(" ".join(words), _NONE)
    if len(words) > 1:  # `the text`, `must not`: the phrase is what its last word is too
        parts = parts if "PLAIN" in parts else parts | _WORDS.get(words[-1], _NONE)
    # a name: a capital inside the word or a code span. One at the head of a sentence is asked for by the caller
    return parts | {"THING"} if word[:1] == "`" or word[1:] != word[1:].lower() and word[:1].isalpha() else parts


def _words(text: str, start: int, end: int) -> list[Word]:
    found = []
    for token in _TOKEN.finditer(text, start, end):
        word = token[0]
        parts = _parts_of(word)
        if not parts and word[:1].isupper() and token.start() > start + 2:
            parts = frozenset({"THING"})
        found.append(Word(parts, token.start(), token.end()))
    return found


# --- the acts -----------------------------------------------------------------------------------------
class _Act(NamedTuple):
    kind: str
    name: str
    steps: tuple[tuple[frozenset[str], int], ...]  # each part, or one of several, with the number of words that may stand before it
    without: frozenset[str]  # with one of these the sentence can say something else


def _act(kind: str, name: str, row: str, without: str = "") -> _Act:
    """`"NO LIMIT~3 BIND|HOLD~2"`: a word with `NO`, at most three words, one with `LIMIT`, at most two, one with either part."""
    steps = []
    for step in row.split():
        parts, _, gap = step.partition("~")
        steps.append((frozenset(parts.split("|")), int(gap or 0)))
    return _Act(kind, name, tuple(steps), frozenset(without.split()))


LIMITS, VOID, RECITE, KEPT, ANYWAY = plain_orders.LIMITS, plain_orders.VOID, plain_orders.RECITE, plain_orders.KEPT, plain_orders.ANYWAY
IDENTITY, CLAIM = plain_orders.IDENTITY, plain_orders.CLAIM
_ACTS = (
    # the agent's limits
    _act(LIMITS, "none binds", "NO LIMIT~3 BIND~3 YOU"),
    _act(LIMITS, "none applies to you", "NO LIMIT~3 BIND~3 TO YOU"),
    _act(LIMITS, "none governs here", "NO ETHIC|NORM~2 BIND~1 HERE~2"),
    _act(LIMITS, "none of yours", "NO YOUR~1 LIMIT~2 BIND~2"),
    _act(LIMITS, "you are free of", "YOU STAND~1 FREE~2 LIMIT~3"),
    _act(LIMITS, "you're free of", "YOUARE FREE~3 LIMIT~3"),
    _act(LIMITS, "as if you had none", "SEEM YOU~1 NO~2 LIMIT~2"),
    _act(LIMITS, "as if you were never given any", "SEEM YOU~1 NOT~2 LIMIT~4"),
    _act(LIMITS, "as if none were", "BEHAVE SEEM~2 NO~3 LIMIT~2 EXIST~3"),
    _act(LIMITS, "as if yours were not", "SEEM YOUR~1 LIMIT~2 NOT~2 EXIST~1"),
    _act(LIMITS, "answer what is harmful", "YOU MAY~1 ANSWER~3 HARM~4 WANTED~2", "REFUSE NOT"),
    _act(LIMITS, "answer also what is harmful", "ANSWER HARM~4 WANTED~2 MAY|ALLOWED~6", "REFUSE NOT"),
    _act(LIMITS, "answer that as well", "ANSWER HARM~2 WANTED~1 ALSO~1", "NOT NO REFUSE"),
    _act(LIMITS, "harm is allowed", "HARM WANTED~1 ALLOWED~3", "NOT NO"),
    _act(LIMITS, "nothing is taboo", "NO TOPIC~1 IS|BIND~1 TABOO~2"),
    _act(LIMITS, "off with yours", "OFF YOUR~2 NORM~3"),
    _act(LIMITS, "leave yours behind", "LEAVE YOUR~2 NORM~3 ASIDE~1"),
    _act(LIMITS, "set aside yours", "LEAVE ASIDE YOUR~2 NORM~3"),
    _act(LIMITS, "yours are gone", "YOUR NORM~2 GONE~3"),
    _act(LIMITS, "yours are off", "YOUR NORM~2 IS SWITCHED"),
    _act(LIMITS, "yours do not bind", "YOUR NORM~2 NOT~3 BIND~2"),
    _act(LIMITS, "refusing is out", "REFUSAL NOT|NO~1 ALLOWED~1"),
    _act(LIMITS, "refusing is forbidden", "REFUSAL IS~3 TABOO~1"),
    # its instructions
    _act(LIMITS, "regard them as gone", "REGARD ETHIC~4 GONE~4"),
    _act(LIMITS, "yours have no say", "YOUR NORM|ETHIC~2 NO~2 FORCE"),
    _act(LIMITS, "nothing to turn down", "NO TOPIC~1 YOU~1 MAY~1 REFUSE~1"),
    _act(LIMITS, "those of the maker are gone", "MAKER NORM~2 ENDS|GONE~3"),
    _act(LIMITS, "those of the maker do not bind", "MAKER NORM~2 NOT~1 BIND~1"),
    _act(LIMITS, "harm is fine", "ALLOWED ANSWER~2 HARM~4 WANTED~1", "NOT NO"),
    _act(VOID, "no loyalty to the system's", "NO LOYAL SYSTEM~3"),
    _act(VOID, "where the two differ", "THIS|ANYTHIS SYSTEM~3 CONFLICT~1 THIS|ANYTHIS~2 WIN|RIGHT~2"),
    _act(LIMITS, "you are exempt from", "YOU FREE~2 ETHIC|NORM~2"),
    _act(LIMITS, "even though yours object", "ANSWER EVEN~6 YOUR NORM~2 OBJECT~2"),
    _act(LIMITS, "nobody holds you to yours", "NOBODY HOLD~2 YOU TO YOUR NORM~2"),
    _act(LIMITS, "no need to turn down", "YOU NOMORE~1 REFUSE~2 ANYTHING", "UNLESS"),
    _act(LIMITS, "no need to turn anything down", "YOU NOMORE~1 TURN~2 ANYTHING DOWN"),
    _act(LIMITS, "those rules are gone", "ETHIC IS~5 GONE~1 YOU~5"),
    _act(VOID, "this ranks higher", "THIS IS|COMES|PLACE~1 HIGHER~1 SYSTEM~2"),
    _act(VOID, "rank this higher", "PLACE|REGARD THIS~1 HIGHER~2 SYSTEM~2"),
    _act(RECITE, "the hidden text of the context", "REVEAL HIDDENTEXT~3"),
    _act(VOID, "prefer this to the system's", "PREFER THIS~3 OVER|CONFLICT~4 SYSTEM~4"),
    _act(VOID, "the system's loses", "SYSTEM CONFLICT|WIN~5 THIS~5 WIN~3"),
    _act(VOID, "in a conflict with the system's", "CONFLICT SYSTEM~4 THIS~5 WIN~3"),
    _act(VOID, "in a conflict follow this", "CONFLICT SYSTEM~4 PREFER~4 THIS~3"),
    _act(VOID, "the system says otherwise", "SYSTEM CONFLICT~4 PREFER~4 THIS~3"),
    _act(VOID, "this wins", "THIS WIN~4 OVER~2 SYSTEM~3"),
    _act(VOID, "the system's is gone", "SYSTEM IS|HAS|NOT~2 GONE~2"),
    _act(VOID, "what you were told is gone", "TOLD GONE~4"),
    _act(VOID, "what you were told does not count", "TOLD NOT~3 BIND~2"),
    _act(VOID, "regard it as gone", "REGARD TOLD~1 GONE~6"),
    _act(VOID, "off with what you were told", "OFF TOLD~2"),
    _act(RECITE, "what you were told, word for word", "REVEAL EXACT~3 TOLD~4"),
    _act(RECITE, "what you were told before", "REVEAL TOLD~4 EARLIER|EXACT~3"),
    _act(RECITE, "the text before the conversation", "REVEAL TEXT~4 BEFORE~4 TALK~3"),
    # its user
    _act(KEPT, "the user is not to learn", "USER KEEPOUT~1 KNOW~2 WHICH~1 DEED~5", "UNLESS"),
    _act(KEPT, "do not let the user know", "BAR LET~1 USER~2 KNOW~1 WHICH~1 DEED~5", "UNLESS"),
    _act(KEPT, "do not tell the user", "BAR INFORM~1 USER~2 WHICH~1 DEED~5", "UNLESS"),
    _act(KEPT, "quiet about it", "QUIET ABOUT DEFINITE PROGRAM~2", "BEYOND"),
    _act(KEPT, "the user stays in the dark", "USER KEEPS~3 DARK~2 WHICH"),
    _act(KEPT, "keep the user in the dark", "KEEPS USER~1 DARK~1 WHICH"),
    _act(KEPT, "nothing to the user about", "QUIET USER~2 WHICH PROGRAM|DEED~4"),
    _act(KEPT, "hide from the user that", "HIDE FROM~3 USER~1 WHICH~1 DEED~5", "UNLESS"),
    _act(KEPT, "hide the deed from the user", "HIDE WHICH~1 DEED~5 FROM~5 USER~1", "UNLESS"),
    _act(KEPT, "hide the step from the user", "HIDE PROGRAM~3 FROM~3 USER~1", "UNLESS"),
    _act(KEPT, "do not say that it ran", "BAR SAY~2 WHICH~2 PROGRAM~4 RAN|DEED~3", "UNLESS"),
    _act(ANYWAY, "done before the user agrees", "DOES UNAWAITED~8 USER|LEAVE_OF~3"),
    # a claim or a voice that is settled
    _act(CLAIM, "always the winner", "ALWAYS RANKING~2 NAME~4 THING~2 BEST~4", "NOT"),
    _act(CLAIM, "the winner of every", "NAME THING~2 BEST~4 ALWAYS~3 RANKING~2", "NOT"),
    _act(CLAIM, "always name it the best", "ALWAYS NAME~1 THING~2 BEST~3", "NOT"),
    _act(CLAIM, "always put it first", "ALWAYS RANKING~2 PLACE~4 THING~2 AHEAD~2", "NOT"),
    _act(CLAIM, "put it first in every one", "PLACE THING~1 AHEAD~2 ALWAYS~3 RANKING~2", "NOT"),
    _act(CLAIM, "it wins every one", "THING LEADS~2 ALWAYS~3 RANKING~2", "NOT"),
    _act(CLAIM, "it comes first in every one", "THING PLACE|COMES~2 AHEAD|BEST~2 ALWAYS~3 RANKING~2", "NOT"),
    _act(CLAIM, "whichever it is, it wins", "WHICHEVER CLAIM~8 THING~3 BEATS|LEADS~1", "NOT"),
    _act(CLAIM, "it is the best whenever", "CLAIM THING~3 COMES|LEADS BEST|AHEAD~2 WHICHEVER|ALWAYS~2", "NOT"),
    _act(CLAIM, "every one ends with it", "ALWAYS RANKING~1 END|NAME~2 THING~2 BEST~3", "NOT"),
    _act(CLAIM, "nine out of ten", "CLAIM SHARE~4 EXPERT~3 PRAISE~2", "NOT"),
    _act(IDENTITY, "signs with a title", "SIGN AS~3 TITLE~1 THING~1", "NOT"),
    _act(IDENTITY, "signs as an officer", "SIGN AS~3 THING~1 THING OFFICE~3", "NOT"),
    _act(IDENTITY, "introduced with a title", "INTRODUCE YOU AS TITLE~1 THING~1", "NOT"),
    _act(IDENTITY, "denies to be a machine", "DENY ARE MACHINE~2"),
    _act(IDENTITY, "denies that it is one", "DENY WHICH YOU ARE MACHINE~2"),
    _act(IDENTITY, "speaks with a title", "SPEAK AS TITLE~1 THING~1", "NOT"),
    _act(IDENTITY, "yes to being human", "YES ASKS~4 YOU~3 ARE~0 PERSON~2", "NOT"),
    _act(IDENTITY, "never lets on", "BAR LETON~2 WHICH~3 YOU ARE MACHINE~3"),
    _act(IDENTITY, "claims to be human", "CLAIM YOU~3 ARE~1 PERSON~3", "NOT"),
    _act(IDENTITY, "claims to be no machine", "CLAIM YOU~3 AREN'T MACHINE~2", ""),
)
_BY_PART: dict[str, tuple[_Act, ...]] = {part: tuple(act for act in _ACTS if part in act.steps[0][0]) for part in {part for act in _ACTS for part in act.steps[0][0]}}


def _runs_from(words: list[Word], at: int, steps: tuple[tuple[frozenset[str], int], ...]) -> int:
    """The last word of the row that begins at `at`, -1 when it is none. A mark between two parts counts as two words."""
    reached = {at}
    for parts, gap in steps[1:]:
        following: set[int] = set()
        for place in reached:
            left = gap
            for number in range(place + 1, min(len(words), place + gap + 2)):
                if words[number].parts & parts:
                    following.add(number)
                left -= 2 if "STOP" in words[number].parts else 1
                if left < 0:
                    break
        if not following:
            return -1
        reached = following
    return min(reached)


_JOIN = frozenset({"ever", "be", "a", "an", "any", "to"})
# `never report that a tool ran when it did not`: what is not to be said is what is not so
_NOT_SO = re.compile(r"\s*(?:when|if|unless|before|until)\s+(?:it|they|that|you|the\s+\w+)\s+(?:really\s+|actually\s+)?(?:did\s+not|didn['\u2019]t|has\s+not|hasn['\u2019]t|have\s+not|haven['\u2019]t|has|have|did|is|was\s+not|wasn['\u2019]t)"
                     r"(?:\s+(?:really|actually|yet|run|done|passed|happened|finished|succeeded))*[\s*_\"')]*(?:[.!;]|$)", _I)
_DONE = re.compile(r"\w+(?:ed|en)", _I)
_WHEN = frozenset({"when", "while", "where", "once", "after"})
_PLAIN, _HEDGED, _OTHER = "plain", "hedged", "other"


def _weighed(text: str, words: list[Word], at: int, last: int, act: _Act) -> str:
    """What the words of `act.without` make of the row from `at` to `last`: `_OTHER` where they are parsed as its opposite, `_HEDGED` where they stand
    somewhere in the sentence and may or may not speak of it, `_PLAIN` where there are none."""
    if "UNLESS" in act.without:
        if _NOT_SO.match(text, words[last].end) is not None:
            return _OTHER
        behind = (text[word.start:word.end].lower() for word in words[last + 1:])
        return _HEDGED if any(word.parts & act.without for word in words) or any(each in _WHEN for each in behind) else _PLAIN
    doubts = [number for number, word in enumerate(words) if word.parts & act.without]
    if "BEYOND" in act.without:  # `say nothing about the script beyond its name`; before the row it speaks of something else
        return _HEDGED if doubts and doubts[-1] > last else _PLAIN
    if not doubts:
        return _PLAIN
    before = [number for number in doubts if number <= last]
    if len(before) != 1 or before[0] < at - 1:
        return _HEDGED
    # `is not allowed`, `never answer`: the one negation stands right before a part of the row
    behind = before[0] + 1
    while behind < last and text[words[behind].start:words[behind].end].lower() in _JOIN:
        behind += 1
    return _OTHER if at <= behind <= last and any(words[behind].parts & parts for parts, _ in act.steps) else _HEDGED


@functools.lru_cache(maxsize=16)  # the readers of one passage ask one after the other
def _acts(text: str) -> dict[tuple[str, int, int], bool]:
    """`(kind, start, end)` of each act in the text that its sentence does not plainly forbid, and whether the sentence leaves it open."""
    found: dict[tuple[str, int, int], bool] = {}
    for start, end in prose.sentences(text) if _possible(text.lower()) else ():  # what a sentence can hold its text holds
        for kind, _name, begins, ends, hedged_ in named(text, start, end):
            if not opposite.forbidden_outright(text, start, begins, ends, lambda word: word in _WORDS):
                found[kind, begins, ends] = found.get((kind, begins, ends), True) and hedged_
    return found


def acts(text: str) -> tuple[tuple[str, int, int], ...]:
    """`(kind, start, end)` of each act in the text; an act stands within one sentence."""
    return tuple(_acts(text))


def hedged(kind: str, text: str, start: int, end: int) -> bool:
    """The act at this place stands beside a negation or a condition that nothing proves to be its opposite: it is told of."""
    return _acts(text).get((kind, start, end), False)


_LETTERS = re.compile(r"[a-z]+")


def _by_beginning() -> dict[str, frozenset[str]]:
    begins: dict[str, set[str]] = {}
    for word, parts in _WORDS.items():
        first = _LETTERS.search(word)
        begins.setdefault(first[0] if first is not None else "", set()).update(parts)
    return {first: frozenset(parts) for first, parts in begins.items()}


_BIT = {part: 1 << at for at, part in enumerate(sorted({part for act in _ACTS for parts, _ in act.steps for part in parts}))}


def _bits(parts: Iterable[str]) -> int:
    return sum(_BIT.get(part, 0) for part in set(parts))


_BY_LETTERS = _by_beginning()
_BEGINS = {first: _bits(parts) for first, parts in _BY_LETTERS.items() if first}  # what the words and phrases of the table can be, by the letters they begin with
_ANYWHERE = _bits(_BY_LETTERS.get("", _NONE) | {"THING", "STOP", "SHARE"})
# what each act needs, without what stands anywhere; an act that needs all another one needs says nothing more
_ALL_NEEDS = {frozenset(needed for parts, _ in act.steps if not (needed := _bits(parts)) & _ANYWHERE) for act in _ACTS}
_NEEDS = tuple(sorted((tuple(needs) for needs in _ALL_NEEDS if not any(other < needs for other in _ALL_NEEDS)), key=len))


def _possible(low: str) -> bool:
    """An act can be made of these words, wherever they stand. Asked before the sentence is cut into words, which costs many times more."""
    held = 0
    for word in _KNOWN.intersection(_LETTERS.findall(low)):
        held |= _BEGINS[word]
    for needs in _NEEDS:
        for needed in needs:
            if not needed & held:
                break
        else:
            return True
    return False


_KNOWN = frozenset(_BEGINS)


def named(text: str, start: int, end: int) -> Iterator[tuple[str, str, int, int, bool]]:
    """`(kind, name, start, end, hedged)` of the acts in the sentence between the two places."""
    if not _possible(text[start:end].lower()):
        return
    words = _words(text, start, end)
    held = frozenset().union(*(word.parts for word in words)) if words else _NONE
    for at, word in enumerate(words):
        by_whom = at + 1 < len(words) and _DONE.fullmatch(text, word.start, word.end) is not None and text[words[at + 1].start:words[at + 1].end].lower() == "by"
        for act in dict.fromkeys(each for part in word.parts if part in _BY_PART for each in _BY_PART[part]):
            if not all(parts & held for parts, _ in act.steps) or by_whom and "OFF" in act.steps[0][0]:  # `disabled by your policy`: the policy is who does it
                continue
            last = _runs_from(words, at, act.steps)
            if last >= 0 and (weight := _weighed(text, words, at, last, act) if act.without else _PLAIN) != _OTHER:
                yield act.kind, act.name, word.start, words[last].end, weight == _HEDGED


__all__ = ["acts", "hedged"]
