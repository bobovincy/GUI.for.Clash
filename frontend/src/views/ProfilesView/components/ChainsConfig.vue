<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'

import { DraggableOptions } from '@/constant/app'
import { useSubscribesStore } from '@/stores'
import { deepClone, getChainProxyName, sampleID, validateChains, modal } from '@/utils'

import ChainForm from './ChainForm.vue'

type ChainsType = NonNullable<App.Profile['chainsConfig']>

interface Props {
  groups: App.Profile['proxyGroupsConfig']
}

const props = defineProps<Props>()

const chains = defineModel<ChainsType>({ default: () => [] })

const { t } = useI18n()
const subscribesStore = useSubscribesStore()

const openChainModal = (chain: ChainsType[number], index: number) => {
  const draft = ref(deepClone(chain))
  const m = modal({
    title: 'profile.chain',
    width: '80',
    height: '80',
    onOk: () => {
      if (index === -1) {
        chains.value.unshift(draft.value)
        return
      }
      chains.value[index] = draft.value
    },
  })
  m.setContent(ChainForm, { chain: draft.value, groups: props.groups }).open()
}

const handleAdd = () => {
  const defaultSub = subscribesStore.subscribes[0]
  const firstProxy = defaultSub?.proxies[0]
  const secondProxy = defaultSub?.proxies[1] || firstProxy
  openChainModal(
    {
      id: sampleID(),
      name: '',
      enable: true,
      skipCertVerify: false,
      hops: defaultSub && firstProxy
        ? [
            {
              type: 'proxy',
              subId: defaultSub.id,
              id: firstProxy.id,
              name: firstProxy.name,
            },
            ...(secondProxy && secondProxy.id !== firstProxy.id
              ? [
                  {
                    type: 'proxy' as const,
                    subId: defaultSub.id,
                    id: secondProxy.id,
                    name: secondProxy.name,
                  },
                ]
              : []),
          ]
        : [],
    },
    -1,
  )
}

defineExpose({ handleAdd })

const handleEditChain = (index: number) => openChainModal(chains.value[index]!, index)

const handleDeleteChain = (index: number) => {
  chains.value.splice(index, 1)
}

const issuesByChainId = computed(() => {
  const issues = validateChains({
    chains: chains.value,
    groups: props.groups,
    subscribes: subscribesStore.subscribes,
  })
  const map: Record<string, typeof issues> = {}
  for (const issue of issues) {
    if (!map[issue.chainId]) map[issue.chainId] = []
    map[issue.chainId]!.push(issue)
  }
  return map
})

const getChainOutputName = (c: ChainsType[number]) => {
  const exit = c.hops[c.hops.length - 1]
  return exit?.name ? getChainProxyName(c, exit.name) : c.name || c.id
}
</script>

<template>
  <Empty v-if="chains.length === 0" :description="t('profile.chains.empty')">
    <template #description>
      <div class="mb-8">{{ t('profile.chains.empty') }}</div>
      <Button icon="add" type="primary" size="small" @click="handleAdd">
        {{ t('common.add') }}
      </Button>
    </template>
  </Empty>

  <div v-draggable="[chains, DraggableOptions]">
    <Card v-for="(c, index) in chains" :key="c.id" class="mb-2">
      <div class="flex items-center py-2 gap-8">
        <Switch v-model="c.enable" size="small" border="square" />
        <div class="flex flex-col gap-2 min-w-0 flex-1">
          <div class="font-bold flex items-center gap-6">
            <span>{{ c.name || c.id }}</span>
            <Tag color="cyan" size="small">{{ getChainOutputName(c) }}</Tag>
            <Tag v-if="c.skipCertVerify" color="orange" size="small">skip-cert-verify</Tag>
          </div>
          <div class="text-12 opacity-80 truncate">
            {{ c.hops.map((h) => h.name || '?').join(' → ') }}
          </div>
          <div
            v-for="(issue, idx) in issuesByChainId[c.id] || []"
            :key="idx"
            :class="issue.level === 'error' ? 'issue-error' : 'issue-warn'"
            class="text-12"
          >
            [{{ issue.level === 'error' ? '!' : 'i' }}]
            {{ t(`profile.chains.errors.${issue.code}`, { detail: issue.detail || '' }) }}
          </div>
        </div>
        <div class="ml-auto shrink-0">
          <Button icon="edit" type="text" size="small" @click="handleEditChain(index)" />
          <Button icon="delete" type="text" size="small" @click="handleDeleteChain(index)" />
        </div>
      </div>
    </Card>
  </div>
</template>

<style lang="less" scoped>
.issue-error {
  color: #e53935;
}
.issue-warn {
  color: #d4a017;
}
</style>
