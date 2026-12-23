package com.xihale.snirect.ui.theme

import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.EaseInOutCubic
import androidx.compose.animation.core.EaseOutCubic
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.spring
import androidx.compose.foundation.interaction.InteractionSource
import androidx.compose.foundation.interaction.PressInteraction
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.Measurable
import androidx.compose.ui.layout.MeasureResult
import androidx.compose.ui.layout.MeasureScope
import androidx.compose.ui.node.LayoutModifierNode
import androidx.compose.ui.node.ModifierNodeElement
import androidx.compose.ui.platform.InspectorInfo
import androidx.compose.ui.unit.Constraints
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

/**
 * Shared motion language for the whole app.
 *
 * Rules (kept in one place so every screen moves the same way):
 * - Entering elements use ease-out; on-screen movement uses ease-in-out.
 * - Exits are always faster than entrances.
 * - Nothing ever animates from scale 0.
 * - Interactions animate with springs so they stay interruptible.
 */
object SnirectMotion {
    /** Entrances: starts fast, feels responsive. */
    val EnterEasing = EaseOutCubic

    /** On-screen movement (steps, accordions, directional slides). */
    val MoveEasing = EaseInOutCubic

    /** Continuous ambient loops (waves). */
    val AmbientEasing = LinearEasing

    /** Press feedback settles in ~120ms. */
    const val PressDurationMillis = 120

    /** Small elements: chips, tags, checkboxes. */
    const val SmallDurationMillis = 150

    /** Color and fade transitions. */
    const val MediumDurationMillis = 220

    /** Content transitions (navigation slides, step changes). */
    const val ContentDurationMillis = 320

    /** Exits finish faster than the matching entrance. */
    const val ExitDurationMillis = 160

    /** Subtle press-down scale; big surfaces feel dead without it. */
    const val PressScale = 0.97f
}

/**
 * Scales the element down slightly while pressed, springing back on release.
 * Pass the same [InteractionSource] the clickable/button uses.
 */
fun Modifier.pressScale(
    interactionSource: InteractionSource,
    pressedScale: Float = SnirectMotion.PressScale
): Modifier = this then PressScaleElement(
    interactionSource = interactionSource,
    pressedScale = pressedScale
)

private data class PressScaleElement(
    private val interactionSource: InteractionSource,
    private val pressedScale: Float
) : ModifierNodeElement<PressScaleNode>() {
    override fun create(): PressScaleNode = PressScaleNode(
        interactionSource = interactionSource,
        pressedScale = pressedScale
    )

    override fun update(node: PressScaleNode) {
        node.update(
            interactionSource = interactionSource,
            pressedScale = pressedScale
        )
    }

    override fun InspectorInfo.inspectableProperties() {
        name = "pressScale"
        properties["interactionSource"] = interactionSource
        properties["pressedScale"] = pressedScale
    }
}

private class PressScaleNode(
    private var interactionSource: InteractionSource,
    private var pressedScale: Float
) : Modifier.Node(), LayoutModifierNode {
    private val scale = Animatable(1f)
    private var isPressed = false
    private var collectJob: Job? = null
    private var animateJob: Job? = null

    override fun onAttach() {
        isPressed = false
        if (scale.value != 1f) {
            animateToTarget()
        }
        startCollecting()
    }

    override fun onDetach() {
        collectJob?.cancel()
        collectJob = null
        animateJob?.cancel()
        animateJob = null
        isPressed = false
    }

    fun update(interactionSource: InteractionSource, pressedScale: Float) {
        val sourceChanged = this.interactionSource != interactionSource
        val scaleChanged = this.pressedScale != pressedScale
        this.interactionSource = interactionSource
        this.pressedScale = pressedScale

        if (!isAttached) return

        if (sourceChanged) {
            isPressed = false
            animateToTarget()
            startCollecting()
        } else if (scaleChanged && isPressed) {
            animateToTarget()
        }
    }

    private fun startCollecting() {
        collectJob?.cancel()
        val currentSource = interactionSource
        collectJob = coroutineScope.launch {
            val pressInteractions = mutableListOf<PressInteraction.Press>()
            currentSource.interactions.collect { interaction ->
                when (interaction) {
                    is PressInteraction.Press -> pressInteractions.add(interaction)
                    is PressInteraction.Release -> pressInteractions.remove(interaction.press)
                    is PressInteraction.Cancel -> pressInteractions.remove(interaction.press)
                }
                val nextPressed = pressInteractions.isNotEmpty()
                if (nextPressed != isPressed) {
                    isPressed = nextPressed
                    animateToTarget()
                }
            }
        }
    }

    private fun animateToTarget() {
        val targetScale = if (isPressed) pressedScale else 1f
        animateJob?.cancel()
        animateJob = coroutineScope.launch {
            scale.animateTo(
                targetValue = targetScale,
                animationSpec = spring(
                    dampingRatio = Spring.DampingRatioNoBouncy,
                    stiffness = Spring.StiffnessMedium
                )
            )
        }
    }

    override fun MeasureScope.measure(
        measurable: Measurable,
        constraints: Constraints
    ): MeasureResult {
        val placeable = measurable.measure(constraints)
        return layout(placeable.width, placeable.height) {
            placeable.placeWithLayer(0, 0) {
                val currentScale = scale.value
                scaleX = currentScale
                scaleY = currentScale
            }
        }
    }
}
