package io.github.kmipkit.agility;

import java.time.Duration;

/**
 * What a recipe of a policy says ({@link Policy#recipe}). From 1.4.0 on.
 *
 * @param name its name in the policy
 * @param makes what it makes and the attributes it sets, as the request that
 *     makes it: a <em>Create</em>, or a <em>Create Key Pair</em> for a pair. As
 *     written: it has no name nor the mark of the policies, which
 *     {@link Guard#keyRequest} adds
 * @param rotateEvery its {@code rotate_every}: how old a key may be before
 *     {@link Guard#rotateIfDue} rotates it; null if it is never due
 */
public record Recipe(String name, KeyRequest makes, Duration rotateEvery) {}
