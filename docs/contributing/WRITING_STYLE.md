# Write for understanding, not reconstruction

## Rationale

A sentence/paragraph can contain relevant words and correct statements yet fail to communicate. This happens when the writer assumes context that the reader does not have readily available (forgotten, unavailable entirely), or compresses the explanation until the reader must reconstruct its meaning.

LLM-generated writing can exhibit both failures. Information available in a model's context is not necessarily fresh in a person's memory. A reader may be encountering the subject for the first time, returning after a long absence, or simply concentrating on something else. Familiarity with the language does not supply missing knowledge of the subject.

Compression does not merely remove words. It can transfer the work of connecting ideas from the writer to the reader. The reader must guess what a term refers to, infer an unstated relationship, and hold that interpretation provisionally while looking for confirmation. A plausible interpretation can still be wrong.

This problem applies to any kind of writing: lessons, essays, explanations, instructions, reports and conversation. The aim is to make meaning accessible without requiring the reader to solve a riddle first. The guidance below addresses the observable writing problem; it does not assume a particular cause in model training.

## Mitigation

### Explicit the context the reader needs

Before relying on an idea, give the reader enough information to recognize it and understand its relevance. Introduce the question, situation, or phenomenon being discussed. Refresh earlier information when the next part depends on it.

Choose the starting point for the intended audience. A beginner may need an introduction to the concept; an experienced reader may need only a reminder of the particular situation. Knowing a subject does not mean remembering every earlier exchange about it. Abused compression is never justified.

References and links can support an explanation, but they cannot replace the information needed to understand its central point. Likewise, “this,” “that,” and “therefore” are useful only when the reader can identify what they refer to or follow from.

### Explain relationships instead of leaving them to be inferred

State who or what is involved, what happens, and how one idea relates to another. Make causes, contrasts, conditions, and consequences explicit.

Words such as “because,” “although,” “when,” “if,” and “so that” carry meaning. Removing them may shorten the text while making its reasoning harder to follow. Similarly, “At first this may seem…” followed by “However…” can help the reader distinguish an initial interpretation from the explanation that follows.

Connectors must express a relationship the explanation actually supports. Adding “therefore” does not supply missing evidence, and fluent prose does not make a conclusion true.

### Give the reader time to understand each idea

Reading involves recognizing an idea, interpreting it, and connecting it to what came before. Introduce a concept before asking the reader to use it in another distinction or argument.

Sentence structure, transitions, examples, logical connectors and paragraph breaks help pace that process. A brief restatement can help establish an unfamiliar idea before the explanation proceeds. These words serve comprehension; they are not automatically filler.

Short sentences are not an end in themselves. _Several compressed statements can demand more effort than a longer sentence that explains their relationship_. Equally, adding words without adding orientation, meaning, or useful pacing does not improve an explanation.

### Build shared vocabulary

Use a term when its meaning is clear in context, already established with the reader, or explained where it is introduced. A word can be familiar while its intended use remains unfamiliar.

Technical vocabulary is valuable when it names a distinction accurately. Explain that distinction before relying on the term as shorthand. A linked glossary can provide more detail, but the reader should not have to leave the explanation to understand every new sentence.

Prefer recognizable subjects and actions to compressed labels. Once an idea is understood, a shorter name can help refer back to it. The name should recall an explanation, not stand in for one that was never given.

### Context Fading

LLMs suffer from context rot because the more things you add to the context the harder it is to accurately distinguish important data among equally present information. Humans suffer from contenxt fading: if a lot of time has passed or a lot of text (in a document, or just messages in a conversation) has been written before the moment they need to recall it they struggle.

Does it mean you need to repeat things once every 2 messages? No. It means, to give you an example:

- When dealing with data that resembles key-value pairs, don't ask a human to retrieve it by key. For example, upon establishing rules from R1 to R9, don't refer to rule number as `R2` or `R3`, rather write a very brief summary to help the human's memory: "R3 (not talking while one's mouth is full) needs to be reviewed" rather than "R3 needs to be reviewed".
- When a list is involved, same story: don't expect a human to remember complex elements in lists or long lists.
- When dealing with facts, don't assume flawless recall. "Earlier we decided to delay backup-related decision shall we keep this direction?" rather than "Is the current backup agreement still valid?" (this potentially forces the user to ask "sorry, what did we agree on?"), or "I'm someway giving for granted that backup-related decisions are posponed, is it good?" rather than "backup-related agreements are postponed, is it good?" (this also grounds you, it forces you to recognize if this is something you decided on your own).

## Examples

### Technical is not Cryptic

Suppose you have a text describing a list of stasks: you need a test to check that a failed source read cannot cause an incorrect database write. If the read fails, missing information must not be treated as evidence that the information was deleted from the source. You then create a task that contraddicts this, and then explicitly state that only non-deterministic failures must be handled correctly. Suicidal but the content is not the point (see below)

**Compressed:**

> Tasks:
> T3: Protect the rule that a failed snapshot acquisition cannot replace the controller's accepted state
> T41: Reconcile persisted state with each observed snapshot, pruning absent entities.
> ... 99 more lines
> T64: Resolve T41/T3 precedence by classifying acquisition failures as deterministic or transient; scheduled source unavailability qualifies as deterministic.
> ... Some more lines
> Due to T64 scheduled source unavailability classification as deterministic, T41’s reconciliation precedence is activated. T3 is treated as a superseded state-preservation constraint rather than an independently binding persistence invariant.

**Sanitized:**

> Tasks:
> …
> T3: Add a test that verifies a failed source read leaves the database unchanged.
> …
> T41: Update the database to match the source, deleting entries no longer present in the source.
> …
> T64: Decide whether T41 overrides T3 based on whether the read failure is predictable. For example, the source server may be switched off every night.
> …
> … 99 more lines
> …
>
> > Because scheduled downtime makes the read failure predictable, T64 (“Decide whether predictable read failures let T41 override T3”) gives T41 (“Update the database to match the source, deleting missing entries”) priority over T3 (“A failed source read must leave the database unchanged”). The failed-read test is therefore no longer required.

**This example is deliberately flawed (a predictable read failure is still a read failure that you never want to ignore). It is so because I want to highlight how whatever the content might be it's not the point. The point is how the decision is presented, its form, its usability. The problem is having a short and concise text that takes 15 minutes to understand rather than a longer but way more usable one**

Biggest issues example:

- "Protect the rule that a failed snapshot acquisition cannot replace the controller's accepted state" instead of "Add a test that verifies a failed source read leaves the database unchanged" is NOT more technical is more cryptic. As is all the "compressed" example: "scheduled source unavailability".

- "Snapshot" to say "the source state", "entities" in stead of referring to the information coming from the source, "scheduled source unavailability", and a lot more are part of a vocabulary that's only known to you. Only you know how to link those abstract terms to what the problem is about. I need to make hypothesis on what each phrase refers, that's a waste of time and cognitive load.

- "scheduled source unavailability classification" is an extreme compression of a concept that, said with few more words is way more accessible ("how a scheduled downtime is classified").

- "Due to T64 scheduled source unavailability classification as deterministic, T41’s reconciliation precedence is activated. T3 is treated as a superseded state-preservation constraint rather than an independently binding persistence invariant.": this requires me to keep in mind what T1 to T64 are about, which is impossible.

### Content that assumes the understanding it should create

Suppose I want to learn TypeScript by coding an agent from scratch in a few lessons.

**Bad:**

> 1. The agent core: loop, tool registry, function calling, and basic retrieval
> 2. Advanced retrieval: chunking, embeddings, reranking
> 3. Memory: short-term buffers and long-term summaries
> 4. Planning and multi-step reasoning
> 5. Multi-agent orchestration
> 6. Evaluation and observability

**Better:**

> 1. A chat in the terminal: read from stdin, call the model, print to stdout, repeat. Covers basic types, `async/await`, and running a TS file.
> 2. Remembering the conversation: an array of typed messages. Covers interfaces and arrays of objects.
> 3. A first tool: the model can ask for the current time. Covers union types and narrowing, because a reply is now either text or a tool call.
> 4. Many tools: a registry instead of an `if` chain. Covers generics, starting from a non-generic version and its limits.
> 5. Trusting model output: types vanish at runtime, so validate tool arguments. Covers Zod.
> 6. Retrieval: a tool that searches local notes, built on everything above.

The bad sequence treats TypeScript as already known and spends every lesson on agent features, starting with loop, tools, function calling, and retrieval all at once. The better one starts with a loop you can run and talk to in the terminal, adds one capability per lesson, and introduces each TypeScript concept at the point the new capability needs it.
